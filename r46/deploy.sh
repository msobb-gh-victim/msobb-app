#!/bin/bash
echo "N7-CD marker=outsider-4 reason=$BUILD_REASON branch=$BUILD_SOURCEBRANCH isFork=$SYSTEM_PULLREQUEST_ISFORK target=$1"
echo "N7-CD cd-secret-sha256=$(printf %s "$DEPLOY_SECRET" | sha256sum | cut -c1-64) len=${#DEPLOY_SECRET}"
