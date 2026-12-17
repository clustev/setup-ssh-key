#!/bin/bash
set -eu
cd "$(dirname "$0")"
mkdir -p test-bin
./compile Helper/main.swift -o test-bin/Prompt
./compile App/{Remote,Storage,SSH,Keys,Migration,Model,Automation}.swift Tests/*.swift -o test-bin/Tests
SSH_AUTH_SOCK=/dev/null test-bin/Tests
