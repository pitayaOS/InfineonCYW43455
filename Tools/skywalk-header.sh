#!/bin/zsh
# Copyright 2026 Alex Garcia
# SPDX-License-Identifier: Apache-2.0
# skywalk-header.sh <KDK extract folder>: InfineonCYW43455/AppleBCMWLANSkywalk.hpp from thin arm64e copies of IOSkywalkFamily, IO80211Family and
# AppleBCMWLANCore in that folder
W="$1"; cd "$(dirname "$0")/.."
python3 Tools/apple-header.py InfineonCYW43455/AppleBCMWLANSkywalk.hpp --returns Tools/apple-returns.txt \
  --base IOEventSource $W/IOSkywalkFamily:IOSkywalkPacketQueue $W/IOSkywalkFamily:IOSkywalkTxSubmissionQueue $W/AppleBCMWLANCore:AppleBCMWLANSkywalkTxSubmissionQueue -- \
  --base IOEventSource $W/IOSkywalkFamily:IOSkywalkPacketQueue $W/IOSkywalkFamily:IOSkywalkTxCompletionQueue $W/AppleBCMWLANCore:AppleBCMWLANSkywalkTxCompletionQueue -- \
  --base IOEventSource $W/IOSkywalkFamily:IOSkywalkPacketQueue $W/IOSkywalkFamily:IOSkywalkRxCompletionQueue $W/AppleBCMWLANCore:AppleBCMWLANSkywalkRxCompletionQueue -- \
  --base IOEventSource $W/IOSkywalkFamily:IOSkywalkPacketQueue $W/IOSkywalkFamily:IOSkywalkRxSubmissionQueue $W/AppleBCMWLANCore:AppleBCMWLANSkywalkRxSubmissionQueue -- \
  --base IOEventSource $W/IO80211Family:IO80211WorkSource $W/AppleBCMWLANCore:AppleBCMWLANSkywalkMulticastQueue -- \
  $W/IOSkywalkFamily:IOSkywalkPacketBufferPool $W/AppleBCMWLANCore:AppleBCMWLANSkywalkPacketPool -- \
  --base IOCommand $W/IOSkywalkFamily:IOSkywalkPacket $W/IOSkywalkFamily:IOSkywalkNetworkPacket $W/IO80211Family:IO80211NetworkPacket -- \
  $W/IO80211Family:IO80211Buffer -- $W/IO80211Family:IO80211BufferPool
