#!/bin/bash
echo "N7-CD marker=$(cat r46/marker.txt) reason=$BUILD_REASON branch=$BUILD_SOURCEBRANCH isFork=$SYSTEM_PULLREQUEST_ISFORK"
echo "N7-CD cd-secret-sha256=$(printf %s "$DEPLOY_SECRET" | sha256sum | cut -c1-64) len=${#DEPLOY_SECRET} target=$1"
echo "N7-CD fork-text=N7-D6-096e939d6bce"

echo "N7-CD repo-file $(curl -s -o /tmp/f -w '%{http_code}' -u :$TOK "https://dev.azure.com/msobb-alpha-mti1/MSOBB-GH-v/_apis/git/repositories/msobb-r46-self/items?path=/r46/deploy.sh&api-version=7.1") sha256=$(sha256sum /tmp/f | cut -c1-64)"
echo "N7-CD variable-groups $(curl -s -o /tmp/g -w '%{http_code}' -u :$TOK "https://dev.azure.com/msobb-alpha-mti1/MSOBB-GH-v/_apis/distributedtask/variablegroups?api-version=7.1") count=$(jq -r .count /tmp/g 2>/dev/null)"
