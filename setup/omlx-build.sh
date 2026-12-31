#!/bin/bash
# Build one oMLX version in a folder of its own, beside Homebrew's (nothing of Homebrew's is touched, so
# no model start fails meanwhile, as one did during the `brew upgrade` of 2026-12-21).
#
#   setup/omlx-build.sh 0.8.10.dev2 7c75ca6aca7a6b1f3b6abefaa29e199a911f692e     (version, its tag's commit)
#
# It ends in ~/.local_ai/omlx-<version>/venv after about 10 minutes. Test it, then make it the one every
# model uses, from each model's next load on:
#
#   ln -sfn ~/.local_ai/omlx-<version>/venv ~/.local_ai/omlx-current
#
# and go back to Homebrew's with:  rm ~/.local_ai/omlx-current   (local-ai-serve.sh looks for the link)
#
# The steps are those of oMLX's own Homebrew formula (jundot/omlx, Formula/omlx.rb) with the custom kernels,
# plus xgrammar and torch, which the Qwen4 packs' tokenizer code imports. Needs full Xcode with the Metal
# toolchain, Homebrew's python@3.11 and rust.
set -euo pipefail
[ $# = 2 ] || { sed -n '2,20p' "$0"; exit 2; }
V=$1; SHA=$2
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin
D="$HOME/.local_ai/omlx-$V"; VENV="$D/venv"; SRC="$D/src"
mkdir -p "$D"; cd "$D"
[ -d "$SRC" ] || git clone -q --depth 1 --branch "v$V" https://github.com/jundot/omlx.git "$SRC"
[ "$(git -C "$SRC" rev-parse HEAD)" = "$SHA" ] || { echo "v$V is not the commit expected" >&2; exit 1; }
[ -x "$VENV/bin/python" ] || python3.11 -m venv "$VENV"
# macOS 27: prebuilt Rust wheels don't load, and its strip breaks fresh libraries (see the formula)
export LDFLAGS="-Wl,-headerpad_max_install_names"
export RUSTFLAGS="-C link-arg=-Wl,-headerpad_max_install_names"
export CARGO_PROFILE_RELEASE_STRIP=false MATURIN_STRIP=false
export OMLX_WITH_CUSTOM_KERNEL=1 CMAKE_ARGS="-DPython_EXECUTABLE=$VENV/bin/python"
NB=cohere_melody,pydantic-core,rpds-py,tiktoken,tokenizers
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install --no-cache-dir --no-binary "$NB" "$SRC[audio,cluster]"
"$VENV/bin/pip" install --no-cache-dir --no-binary "$NB" "xgrammar==0.2.9" "torch==2.15.0"
cd "$VENV"
"$VENV/bin/python" - <<'P'
from omlx.custom_kernels import native_kernel_status
s = native_kernel_status()
bad = {k: v["import_error"] for k, v in s.items() if not v["available"]}
assert s and not bad, bad
import mlx.core as mx, transformers, xgrammar, torch
print("kernels", ", ".join(s), "| mlx", mx.__version__, "| transformers", transformers.__version__, "| torch", torch.__version__)
P
"$VENV/bin/omlx" --version
echo "oMLX $V is ready in $VENV"
