# The Trivy image that ci.yml and images.yml run to scan the OpenRMM images.
# Nothing builds this file. It names the image here, by tag and digest, so that
# Dependabot's docker ecosystem keeps it current; the workflows read the
# reference from this line and refuse to run one that has no digest.
FROM aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36
