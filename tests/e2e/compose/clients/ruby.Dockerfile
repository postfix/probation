# A Ruby client container: the pinned Ruby image, which carries RubyGems and Bundler (the stack
# itself is offline, so nothing is installed at run time).
ARG RUBY_IMAGE=docker.io/library/ruby:3.3.8-slim-bookworm@sha256:307aed56240959e9cd3fcc10740ae8d0e6c461e9b42efc076100d4f8126b87b9
FROM ${RUBY_IMAGE}
WORKDIR /work
