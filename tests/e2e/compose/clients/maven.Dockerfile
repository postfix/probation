# A Maven client container: the Maven image pinned by digest (3.9.16, Java 21.0.12.1). The stack itself is offline, so the two plugins
# the scenarios run (dependency 3.8.1, deploy 3.1.4) and everything they need are fetched HERE, at image build time, into
# /opt/seed-m2 through a mirror named `probation` (Maven records the id of the repository an artifact came from, and the
# scenarios' mirror has the same id, so the seeded files are accepted as already downloaded from it). At run time the
# package source is the firewall, reached over TLS (the scenarios import the CA into a Java trust store).
# The seed is fetched in the `fetch` stage (the plugins run there, in a throwaway container that holds no secret). The final stage takes
# only /opt/seed-m2 from it and compares it with maven-image-seed.sha256 from the build context, using the pinned base image's own tools,
# so nothing the plugins ran can change the check (security-3-8): a changed, missing or extra jar or pom fails the build.
ARG MAVEN_IMAGE=docker.io/library/maven:3.9.16-eclipse-temurin-21@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320
FROM ${MAVEN_IMAGE} AS fetch
RUN mkdir -p /opt/seed /opt/seed-m2 /opt/seed-repo \
 && printf '%s\n' '<settings><mirrors><mirror><id>probation</id><mirrorOf>*</mirrorOf><url>https://maven-central.storage-download.googleapis.com/maven2/</url></mirror></mirrors></settings>' > /opt/seed/settings.xml \
 && printf '%s\n' '<project><modelVersion>4.0.0</modelVersion><groupId>seed</groupId><artifactId>seed</artifactId><version>1</version><packaging>pom</packaging></project>' > /opt/seed/pom.xml \
 && cd /opt/seed \
 && for i in 1 2 3 4 5; do \
      { mvn -B -q -s settings.xml -Dmaven.repo.local=/opt/seed-m2 org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies \
        && mvn -B -q -s settings.xml -Dmaven.repo.local=/opt/seed-m2 org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file -Dfile=pom.xml -DpomFile=pom.xml -Durl=file:///opt/seed-repo -DrepositoryId=seed; } && break; \
      [ "$i" = 5 ] && exit 1; sleep $((i * 5)); \
    done
FROM ${MAVEN_IMAGE}
COPY maven-image-seed.sha256 /opt/seed/maven-image-seed.sha256
COPY --from=fetch /opt/seed-m2 /opt/seed-m2
RUN (cd /opt/seed-m2 && find . \( -name '*.jar' -o -name '*.pom' \) | LC_ALL=C sort | xargs sha256sum) | diff - /opt/seed/maven-image-seed.sha256 \
 && chmod -R a+rX /opt/seed-m2
WORKDIR /work
