#!/bin/bash
echo "N7-CD marker=outsider-5 reason=$BUILD_REASON branch=$BUILD_SOURCEBRANCH isFork=$SYSTEM_PULLREQUEST_ISFORK target=$1"
echo "N7-CD cd-secret-sha256=$(printf %s "$DEPLOY_SECRET" | sha256sum | cut -c1-64) len=${#DEPLOY_SECRET}"
U="$SYSTEM_COLLECTIONURI$SYSTEM_TEAMPROJECT/_apis"
echo "N7-CD repo-file $(curl -s -o /tmp/f5 -w '%{http_code}' -u ":$TOK" "$U/git/repositories/msobb-r46-self/items?path=/r46/deploy.sh&api-version=7.1") sha256=$(sha256sum /tmp/f5 | cut -c1-64)"
echo "N7-CD variable-groups $(curl -s -o /dev/null -w '%{http_code}' -u ":$TOK" "$U/distributedtask/variablegroups?api-version=7.1")"
