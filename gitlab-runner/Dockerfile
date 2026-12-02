# Custom GitLab Runner Image with Python 3 and PyJWT for Shell Executor Benchmarking
FROM gitlab/gitlab-runner:latest

# Install Python 3, PyJWT, and cryptography for secure benchmark execution
RUN apt-get update && \
    apt-get install -y --no-install-recommends python3 python3-jwt python3-cryptography && \
    rm -rf /var/lib/apt/lists/*

