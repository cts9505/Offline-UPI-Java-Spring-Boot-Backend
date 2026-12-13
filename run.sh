#!/bin/sh
# Runs the server with the JDK alone (no Maven needed).
set -e
cd "$(dirname "$0")"
rm -rf target/standalone && mkdir -p target/standalone
javac --release 17 -d target/standalone \
  src/main/java/com/demo/upimesh/core/*.java src/main/java/com/demo/upimesh/standalone/*.java
exec java -cp target/standalone com.demo.upimesh.standalone.StandaloneServer
