# Среда сборки и тестов Arsenal под Linux.
# Образ закреплён по хешу. Обновление: docker pull rust:1-trixie и новый хеш из docker image inspect.
FROM rust:1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2
RUN apt-get update && apt-get install -y --no-install-recommends \
    libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev \
    build-essential pkg-config file patchelf xdg-utils curl \
    mingw-w64 nsis \
    openssh-client openssh-server sshpass putty-tools ansible-core python3-pytest \
    xvfb xauth dbus-x11 imagemagick xdotool fonts-dejavu-core gnome-keyring \
 && (apt-get install -y --no-install-recommends keepassxc-minimal || apt-get install -y --no-install-recommends keepassxc) \
 && rm -rf /var/lib/apt/lists/*
# Node закреплён по хешу, как в Dockerfile.package: Node 20 из Debian слишком стар для тестов интерфейса.
RUN curl -fsSLo /tmp/node.tar.gz https://nodejs.org/dist/v24.11.1/node-v24.11.1-linux-x64.tar.gz \
 && echo "58a5ff5cc8f2200e458bea22e329d5c1994aa1b111d499ca46ec2411d58239ca  /tmp/node.tar.gz" | sha256sum -c - \
 && tar xzf /tmp/node.tar.gz -C /usr/local --strip-components=1 && rm /tmp/node.tar.gz
RUN rustup component add clippy rustfmt && rustup target add x86_64-pc-windows-gnu \
 && npm install -g pnpm@10.34.10
ENV CARGO_TARGET_DIR=/target CARGO_TERM_COLOR=never
WORKDIR /work
