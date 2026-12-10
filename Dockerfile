FROM gcc:13-bookworm AS build
WORKDIR /src
COPY . .
RUN make -j"$(nproc)" LDFLAGS="-static-libstdc++ -static-libgcc" ysn

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends libstdc++6 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/ysn /usr/local/bin/ysn
COPY --from=build /src/docs /usr/local/share/ysn/docs
COPY --from=build /src/examples /usr/local/share/ysn/examples
COPY --from=build /src/LICENSE /usr/local/share/ysn/LICENSE
WORKDIR /work
ENTRYPOINT ["ysn"]
