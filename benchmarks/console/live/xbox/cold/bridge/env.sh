export LD_LIBRARY_PATH="$PWD/deps/usr/lib/x86_64-linux-gnu:$PWD/build:${LD_LIBRARY_PATH:-}"
export VK_ICD_FILENAMES="$PWD/deps/usr/share/vulkan/icd.d/lvp_icd.json"
export XDG_RUNTIME_DIR="$PWD/build"
export XDG_CACHE_HOME="$PWD/build/cache"
export XERMU_GPU_MODEL=sync
