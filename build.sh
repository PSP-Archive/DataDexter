#!/bin/bash

buildfile="Resources/buildnum.txt"

rm -f *.o *.elf PARAM.SFO EBOOT.PBP buildinfo.c

if [ ! -f "$buildfile" ]; then
    echo "1" >"$buildfile"
fi

buildnum=$(cat "$buildfile")
builddate=$(date "+%Y-%m-%d %H:%M")

echo "building DataDexter #$buildnum ($builddate)"

mkdir -p build
cd build

cmake_out=$(mktemp)
make_out=$(mktemp)

psp-cmake -DBUILD_PRX=1 -DENC_PRX=1 -DBUILD_DATE="$builddate" -DBUILD_NUM="$buildnum" .. >"$cmake_out" 2>&1
cmake_rc=$?
if [ $cmake_rc -ne 0 ]; then
    echo "CMake configuration failed:"
    sed -n '1,200p' "$cmake_out"
    rm -f "$cmake_out" "$make_out"
    exit $cmake_rc
fi

make >"$make_out" 2>&1
make_rc=$?
if [ $make_rc -ne 0 ]; then
    echo "Build failed: "
    sed -n '1,200p' "$make_out"
    rm -f "$cmake_out" "$make_out"
    exit $make_rc
fi

# If there are warnings, show them; otherwise remain quiet
if grep -i -n "warning" "$make_out" >/dev/null 2>&1; then
    echo "Build completed, with warnings:"
    grep -i "warning" -n "$make_out" | sed -n '1,200p'
fi

rm -f "$cmake_out" "$make_out"

if [ $? -eq 0 ]; then
    cp EBOOT.PBP ..
    cd ..
    echo $((buildnum + 1)) >"$buildfile"
    rm -f *.o *.elf PARAM.SFO buildinfo.c
    rm -rf build
    mkdir -p PSP/GAME/DataDexter
    mv EBOOT.PBP PSP/GAME/DataDexter/
    archive_out=$(mktemp)
    7z a -t7z -mx=9 DataDexter_PSP.7z PSP >"$archive_out" 2>&1
    arch_rc=$?
    if [ $arch_rc -ne 0 ]; then
        echo "Archiving failed??"
        sed -n '1,200p' "$archive_out"
        rm -f "$archive_out"
        echo "done!"
    else
        rm -f "$archive_out"
        echo "done!"
    fi
else
    echo "fuck!"
    exit 1
fi
