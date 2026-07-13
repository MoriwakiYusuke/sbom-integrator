FROM python:3.13-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        git \
        curl \
        wget \
        ca-certificates \
        perl \
        libdigest-sha-perl \
        libregexp-common-perl \
        libio-captureoutput-perl \
        make \
    && rm -rf /var/lib/apt/lists/*

# Microsoft sbom-tool.
# amd64: official self-contained binary (no dotnet runtime required).
# arm64 (e.g. Apple Silicon): Microsoft ships no linux-arm64 binary, so install
# the .NET 8 runtime and run the framework-dependent NuGet tool instead.
ARG TARGETARCH
ARG SBOM_TOOL_VERSION=4.1.5
# DOTNET_SYSTEM_GLOBALIZATION_INVARIANT avoids the libicu dependency on slim images
ENV DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
RUN if [ "$TARGETARCH" = "arm64" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends libstdc++6 zlib1g \
        && rm -rf /var/lib/apt/lists/* \
        && curl -sSfL https://dot.net/v1/dotnet-install.sh \
            | bash /dev/stdin --channel 8.0 --runtime dotnet --install-dir /usr/share/dotnet \
        && wget -q -O /tmp/sbom-tool.nupkg \
            "https://www.nuget.org/api/v2/package/Microsoft.Sbom.DotNetTool/${SBOM_TOOL_VERSION}" \
        && python3 -m zipfile -e /tmp/sbom-tool.nupkg /opt/sbom-tool \
        && rm /tmp/sbom-tool.nupkg \
        && printf '#!/bin/sh\nexec /usr/share/dotnet/dotnet /opt/sbom-tool/tools/net8.0/any/Microsoft.Sbom.DotNetTool.dll "$@"\n' \
            > /usr/local/bin/sbom-tool \
        && chmod +x /usr/local/bin/sbom-tool; \
    else \
        wget -q -O /usr/local/bin/sbom-tool \
            "https://github.com/microsoft/sbom-tool/releases/download/v${SBOM_TOOL_VERSION}/sbom-tool-linux-x64" \
        && chmod +x /usr/local/bin/sbom-tool; \
    fi

# Syft
RUN curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh \
        | sh -s -- -b /usr/local/bin

# Trivy
RUN curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin

# ninka (license/copyright extractor)
RUN git clone --depth 1 https://github.com/dmgerman/ninka /opt/ninka \
    && cd /opt/ninka \
    && perl Makefile.PL \
    && make \
    && make install

WORKDIR /app

COPY . /app

RUN pip install --no-cache-dir -e .

# DEFAULT_OUTPUT_DIR is computed as Path(__file__).resolve().parent / "output",
# so it resolves to /app/src/sbom_unifier/output. Symlink that to /app/output
# so users can bind-mount the friendly path: -v $(pwd)/output:/app/output.
RUN mkdir -p /app/output \
    && ln -sfn /app/output /app/src/sbom_unifier/output

# Declare /app/output as a volume so persistence works even without -v.
# Caveat: anonymous volumes + --rm means a fresh volume per run (jobs.db
# resets each time). For cross-run persistence, pass an explicit -v
# (bind mount or named volume).
VOLUME ["/app/output"]

EXPOSE 5000

CMD ["sbom-unifier-web", "--host", "0.0.0.0"]
