#!/bin/sh
# Builds the KDE parts for the iPhone simulator. Usage: build-kf.sh <version> <install folder> <work folder>
# Needs QT_IOS and QT_HOST (Qt folders).
set -eu
version=$1 prefix=$2 work=$3
mkdir -p "$work"
for name in extra-cmake-modules breeze-icons kirigami; do
    git clone -q --depth 1 --branch "$version" "https://github.com/KDE/$name" "$work/$name"
done
cmake -S "$work/extra-cmake-modules" -B "$work/ecm" -G Ninja -DBUILD_TESTING=OFF -DCMAKE_PREFIX_PATH="$QT_HOST" -DCMAKE_INSTALL_PREFIX="$prefix"
cmake --build "$work/ecm" --target install
# Programs that prepare the icons, and have to run on this computer
cmake -S "$work/breeze-icons" -B "$work/tools" -G Ninja -DBUILD_TESTING=OFF -DWITH_ICON_GENERATION=OFF -DCMAKE_PREFIX_PATH="$QT_HOST;$prefix"
cmake --build "$work/tools" --target generate-symbolic-dark qrcAlias
tools=$(dirname "$(find "$work/tools" -name qrcAlias -type f | head -1)")
for name in breeze-icons kirigami; do
    ignore=OFF
    [ $name = breeze-icons ] && ignore=ON # it's only icons, but its list of platforms leaves out iOS
    "$QT_IOS/bin/qt-cmake" -S "$work/$name" -B "$work/$name-build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
        -DBUILD_SHARED_LIBS=OFF -DKF_IGNORE_PLATFORM_CHECK=$ignore -DWITH_ICON_GENERATION=OFF -DSKIP_INSTALL_ICONS=ON \
        -DCMAKE_DISABLE_FIND_PACKAGE_OpenMP=ON -DUSE_DBUS=OFF -DKF6_HOST_TOOLING="$tools" -DQT_HOST_PATH="$QT_HOST" \
        -DCMAKE_OSX_SYSROOT=iphonesimulator -DCMAKE_OSX_ARCHITECTURES=x86_64 \
        -DECM_DIR="$prefix/share/ECM/cmake" -DCMAKE_FIND_ROOT_PATH="$prefix" -DCMAKE_INSTALL_PREFIX="$prefix"
    cmake --build "$work/$name-build" --target install
done
