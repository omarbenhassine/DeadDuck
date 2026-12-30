#!/bin/sh
# Makes a fresh Ghidra small, and adds TakeApart to it. Usage: prepare.sh FOLDER
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$1"
rm -rf docs Extensions GPL server Ghidra/Debug
for feature in BSim BSimFeatureVisualizer GhidraGo GhidraServer GnuDemangler PyGhidra Sarif VersionTracking; do
    rm -rf "Ghidra/Features/$feature"
done
# A library for 7z files, which DeadDuck never opens this way. Its licence, the LGPL, would ask for
# its source code as well.
rm -r Ghidra/Features/FileFormats/lib/sevenzipjbinding-*.jar Ghidra/Features/FileFormats/data/sevenzipnativelibs
jars=$(find Ghidra -name '*.jar' -path '*/lib/*' | tr '\n' ':')
mkdir /tmp/classes
javac -nowarn -proc:none -cp "$jars" -d /tmp/classes "$here/TakeApart.java"
jar --create --file Ghidra/patch/takeapart.jar -C /tmp/classes .
rm -r /tmp/classes
chmod +x Ghidra/Features/Decompiler/os/linux_*/*
chmod -R a+rX .
