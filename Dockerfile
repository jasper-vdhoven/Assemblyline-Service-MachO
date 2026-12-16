ARG branch=latest
FROM cccs/assemblyline-v4-service-base:$branch

# Python path to the service class from your service directory
ENV SERVICE_PATH=macho.macho.MachO

# Install python dependencies
USER assemblyline
COPY pyproject.toml pyproject.toml
RUN pip install \
    --no-cache-dir \
    --user \
    . && \
    rm -rf ~/.cache/pip && \
    rm -rf pyproject.toml

# Copy service code
WORKDIR /opt/al_service
COPY ./macho ./macho

# Setting service manifest
COPY ./service_manifest.yml .

# Copy license
COPY ./LICENSE .

# Set owner
USER root
RUN chown -R assemblyline /opt/al_service

# Patch version in manifest
ARG version=4.8.0.stable1
RUN sed -i -e "s/\$SERVICE_TAG/$version/g" service_manifest.yml

# Switch to assemblyline user
USER assemblyline
