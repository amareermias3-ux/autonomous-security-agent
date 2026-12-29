#!/bin/bash

if [ -z "${MSF_RPC_PASS:-}" ] || [ "${MSF_RPC_PASS}" = "changeme" ]; then
  echo "[!] Set a non-default MSF_RPC_PASS environment variable before starting." >&2
  exit 1
fi


echo "🚀 Starting Metasploit RPC daemon..."
msfrpcd -U msf -P "${MSF_RPC_PASS}" -S -a 127.0.0.1 -p 55553 &

# Metasploit እስኪነሳ ትንሽ ጠብቅ
sleep 10

echo "🌐 Starting Streamlit Dashboard on 0.0.0.0:8501..."
streamlit run streamlit_app.py --server.address 0.0.0.0 --server.port 8501
