#!/bin/sh
# Tests the server logic with the JDK alone (no Maven or internet needed).
set -e
cd "$(dirname "$0")"
rm -rf target/check && mkdir -p target/check
javac --release 17 -Xlint:all,-serial -d target/check \
  src/main/java/com/demo/upimesh/core/*.java src/test/java/com/demo/upimesh/*.java
java -cp target/check com.demo.upimesh.ClearinghouseCheck
