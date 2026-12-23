FROM python:3.13-bookworm

# The scanner expects the checkout at /src.
COPY . /src
WORKDIR /src

# Install everything while the network is available, the scan runs offline.
RUN pip install --no-cache-dir -e . \
      -r requirements/examples.txt \
      -r requirements/lint.txt \
      -r requirements/test.txt
