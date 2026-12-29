#!/bin/bash

MSF_RPC_PASSWORD="${ASA_MSF_RPC_PASSWORD:-${MSF_RPC_PASS:-}}"
if [ -z "${MSF_RPC_PASSWORD}" ] || [ "${MSF_RPC_PASSWORD}" = "changeme" ]; then
  echo "[!] Set a non-default ASA_MSF_RPC_PASSWORD environment variable before starting." >&2
  exit 1
fi


echo "🚀 Starting Metasploit RPC daemon..."
msfrpcd -U msf -P "${MSF_RPC_PASSWORD}" -S -a 127.0.0.1 -p 55553 &

# Metasploit እስኪነሳ ትንሽ ጠብቅ
sleep 10

STREAMLIT_ADDRESS="${ASA_STREAMLIT_ADDRESS:-127.0.0.1}"
echo "🌐 Starting Streamlit Dashboard on ${STREAMLIT_ADDRESS}:8501..."
streamlit run streamlit_app.py --server.address "${STREAMLIT_ADDRESS}" --server.port 8501
