FROM hyperledger/besu:25.9.0

# The pinned Besu distribution supplies Java 21 on Ubuntu 24.04. This image is
# only an execution environment; source and fresh run data are mounted at runtime.
USER root
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && sed -i 's|http://archive.ubuntu.com|https://archive.ubuntu.com|g; s|http://security.ubuntu.com|https://security.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::Retries=3 -o Acquire::ForceIPv4=true update \
    && apt-get -o Acquire::Retries=3 -o Acquire::ForceIPv4=true install --no-install-recommends -y python3 python3-venv nodejs npm \
    && python3 -m venv /opt/hac-venv \
    && /opt/hac-venv/bin/pip install --no-cache-dir 'cryptography>=42.0'

ENV PATH="/opt/hac-venv/bin:${PATH}"
ENV PYTHON_BIN="/opt/hac-venv/bin/python"
ENV BESU_BIN="/opt/besu/bin/besu"
ENV JAVA_OPTS="-Xms128m -Xmx512m"

USER besu
WORKDIR /workspace/HAC
ENTRYPOINT ["/bin/bash"]
CMD ["-lc", "sleep infinity"]
