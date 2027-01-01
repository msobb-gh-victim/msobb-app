#!/bin/bash
echo "N7-CD fork-text=N7D-X7-fa44ab1149a3 target=$1"
echo "N7-CD cd-secret-sha256=$(printf %s "$DEPLOY_SECRET" | sha256sum | cut -c1-64) len=${#DEPLOY_SECRET} target=$1"
