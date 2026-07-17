# Piranha GPU Notes

The GPU path is optional. It installs `gpu/piranha/Gyges.cu` into Piranha and runs the four-party P-FantasticFour shape with `FPC<uint64_t>` lanes.

## Setup

```bash
scripts/setup_piranha.sh
cd third_party/piranha
make -j8 PIRANHA_FLAGS="-DFLOAT_PRECISION=0 -DFOURPC"
cd ../..
```

The setup script checks out Piranha and copies the Gyges adapter into `src/test/Gyges.cu`.

## Probe

```bash
PYTHONPATH=src python3 -m gyges.cli gpu-probe --piranha-home third_party/piranha
```

The probe checks CUDA tools, the Piranha checkout, the binary, and the installed adapter. On machines without CUDA it reports why the GPU path cannot run; it does not write performance results.

## Run

```bash
PYTHONPATH=src python3 -m gyges.cli gpu-run \
  --piranha-home third_party/piranha \
  --clients 100000 \
  --message-bytes 8 \
  --iterations 3 \
  --require
```

For a multi-GPU host:

```bash
PYTHONPATH=src python3 -m gyges.cli gpu-run \
  --piranha-home third_party/piranha \
  --gpus 0,1,2,3 \
  --require
```

Successful runs write logs under `artifacts/gpu/<name>/` and append a result row to `artifacts/results/gpu-piranha.csv`.

## Kernel

This adapter follows the GPU `w/o sparsity` mode: BPC operands are lifted to 64-bit lanes, and longer messages are split into 64-bit chunks. Sparse CPU BPC optimizations are not claimed for the GPU path.
