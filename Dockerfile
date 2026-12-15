# syntax=docker/dockerfile:1
FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df AS bundled-model
ENV MODEL_REVISION=e9b6763023c676ca8431644204f50c2b100d9aab
ENV MODEL_CACHE=/opt/cti-bundle/model-cache/models--nomic-ai--nomic-embed-text-v1.5
WORKDIR ${MODEL_CACHE}/snapshots/${MODEL_REVISION}
ADD --checksum=sha256:9ab00bd92cee80a569f708140b7b6c1661a65891ff3765b1519e181ba2f2c92b https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/config.json ./config.json
ADD --checksum=sha256:d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66 https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/tokenizer.json ./tokenizer.json
ADD --checksum=sha256:d7e0000bcc80134debd2222220427e6bf5fa20a669f40a0d0d1409cc18e0a9bc https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/tokenizer_config.json ./tokenizer_config.json
ADD --checksum=sha256:5d5b662e421ea9fac075174bb0688ee0d9431699900b90662acd44b2a350503a https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/special_tokens_map.json ./special_tokens_map.json
ADD --checksum=sha256:07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3 https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/vocab.txt ./vocab.txt
ADD --checksum=sha256:b4342336debaea79de872370664b0aaeb67dea4605513d00ee236ea871a81f27 https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/onnx/model_quantized.onnx ./onnx/model_quantized.onnx
ADD --checksum=sha256:4430178908fbd574fdb6457e302d23e643d733ed036b5777180b0806946767b2 https://huggingface.co/nomic-ai/nomic-embed-text-v1.5/resolve/${MODEL_REVISION}/README.md /opt/cti-bundle/licenses/nomic-model-card.md
ADD --checksum=sha256:cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 https://www.apache.org/licenses/LICENSE-2.0.txt /opt/cti-bundle/licenses/Apache-2.0.txt
RUN mkdir -p "$MODEL_CACHE/refs" \
    && printf '%s' "$MODEL_REVISION" > "$MODEL_CACHE/refs/main" \
    && chmod -R a+rX /opt/cti-bundle

FROM python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git libmagic1 openssl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/odysafe/ODYSAFE-CTI
COPY scripts/requirements.lock scripts/requirements.lock
RUN python -m pip install --no-cache-dir -r scripts/requirements.lock gunicorn==23.0.0 \
    && python -m pip check
COPY --from=bundled-model /opt/cti-bundle /opt/cti-bundle
COPY scripts/pinned_sources.json scripts/pinned_sources.json
COPY cti-platform/ cti-platform/
COPY docker/entrypoint.sh /usr/local/bin/cti-entrypoint

ARG CTI_LITE=0
RUN if [ "$CTI_LITE" = 1 ]; then \
        cd cti-platform && rm modules/github_repo.py modules/github_repo_rtm.py \
            modules/github_repo_data_shield.py modules/apt_annotations.py \
            templates/deepdarkcti.html templates/ransomware_tools.html templates/mitre_attack.html \
            templates/partials/cti_resource_tabs.html static/js/deepdarkcti.js \
            static/js/ransomware_tools.js static/css/cti_resources_pages.css; \
    fi
ENV CTI_LITE=${CTI_LITE}
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
WORKDIR /opt/odysafe/ODYSAFE-CTI/cti-platform
ENTRYPOINT ["/bin/sh", "/usr/local/bin/cti-entrypoint"]
