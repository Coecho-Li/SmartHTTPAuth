# SPDX-License-Identifier: GPL-3.0-or-later
# Build and run SmartHTTPAuth on Debian trixie. The build stage mirrors CI so
# the same compiler and library versions are used for local image builds.
FROM debian:trixie AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        cmake \
        g++ \
        git \
        libargon2-dev \
        libboost-dev \
        libcrypt-dev \
        libmariadb-dev \
        libpq-dev \
        libsqlite3-dev \
        libssl-dev \
        libtomlplusplus-dev \
        ninja-build \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .
RUN cmake -S . -B build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DSHA_BUILD_TESTS=OFF \
    && cmake --build build \
    && cmake --install build

FROM debian:trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libargon2-1 \
        libcrypt1 \
        libmariadb3 \
        libpq5 \
        libsqlite3-0 \
        libssl3 \
        libtomlplusplus3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /var/lib/smart-http-auth \
        --shell /usr/sbin/nologin smart-http-auth \
    && install -d -o smart-http-auth -g smart-http-auth \
        /var/lib/smart-http-auth /etc/smart-http-auth /run/smart-http-auth

COPY --from=build /usr/local/bin/smart-http-auth /usr/local/bin/smart-http-auth

USER smart-http-auth
VOLUME ["/var/lib/smart-http-auth"]
ENTRYPOINT ["/usr/local/bin/smart-http-auth"]
CMD ["run", "--config", "/etc/smart-http-auth/config.toml"]
