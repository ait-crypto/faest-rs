#!/bin/bash

set -e # Exit immediately if any command exits with a non-zero status

helpFunction()
{
  echo ""
  echo "Usage: test_with_valgrind.sh [--opt-simd] [--cpu-native] [-h]"
  echo -e "\t--opt-simd Enable SIMD optimizations with runtime CPU detection."
  echo -e "\t--cpu-native Target the host CPU and enable SIMD optimizations."
  echo -e "\t-h Print the script help message."
}

for arg in "$@"; do
   case "$arg" in
      --opt-simd )
        opt_simd=true ;;
      --cpu-native )
        cpu_native=true ;;
      h ) helpFunction ;;
      ? ) helpFunction ;;
      *)
        helpFunction 
        exit 1 ;;
   esac
done

if [[ "$cpu_native" == true ]] ; then
    echo "Testing host CPU build with SIMD enabled..."
    RUSTFLAGS="-C target-cpu=native --cfg=valgrind=\"enabled\"" cargo test -r --no-default-features --features std,randomized-signer,opt-simd --test=memcheck
elif [[ "$opt_simd" == true ]] ; then
    echo "Testing portable build with runtime SIMD detection..."
    RUSTFLAGS="--cfg=valgrind=\"enabled\"" cargo test -r --no-default-features --features std,randomized-signer,opt-simd --test=memcheck
else
    echo "Testing portable build with SIMD disabled..."
    RUSTFLAGS="--cfg=valgrind=\"enabled\"" cargo test -r --no-default-features --features std,randomized-signer --test=memcheck
fi
echo "Done."
