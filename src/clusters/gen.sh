#!/bin/sh
set -e

python3 -m gen.generate ./xml-1.6 ./codec
rustfmt --edition 2021 codec/mod.rs
