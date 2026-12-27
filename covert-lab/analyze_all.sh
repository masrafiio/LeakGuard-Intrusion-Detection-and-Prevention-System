#!/usr/bin/env bash
# Runs the whole analysis on the recorded pcaps, saves every output as a text file in
# ./results, and backs results + pcaps up to the shared folder.
#
# Run on the INSIDER VM, inside this folder:
#     sudo bash analyze_all.sh <insider-ip> <receiver-ip>
set -u
HOME_IP="${1:?usage: sudo bash analyze_all.sh <insider-ip> <receiver-ip>}"
R="${2:?usage: sudo bash analyze_all.sh <insider-ip> <receiver-ip>}"
U="${SUDO_USER:-$USER}"
mkdir -p results

echo "##### 1/6 Suricata baseline"
python3 replay.py --home "$HOME_IP" --receiver "$R" | tee results/replay_output.txt
echo; echo "##### 2/6 Detector v1"
python3 detector.py --home "$HOME_IP" pcaps/*.pcap --out results/v1 | tee results/detector_v1_output.txt
echo; echo "##### 3/6 Detector v2 (--dns-burst)"
python3 detector.py --home "$HOME_IP" --dns-burst pcaps/*.pcap --out results/v2 | tee results/detector_v2_output.txt
echo; echo "##### 4/6 Sensitivity analysis"
python3 sensitivity.py --home "$HOME_IP" | tee results/sensitivity_output.txt
echo; echo "##### 5/6 AI detector v3 (Local Outlier Factor + leak budget)"
mkdir -p results/ai
python3 ai_detector.py --home "$HOME_IP" | tee results/ai/ai_output.txt
echo; echo "##### 6/6 Tables and figures"
python3 make_results.py | tee results/make_results_output.txt

chown -R "$U:" . 2>/dev/null
SHARE="/home/$U/share/covert-lab"
if [ -d "$SHARE" ]; then
  cp -r results pcaps "$SHARE/" && echo "backed up results/ and pcaps/ to $SHARE"
else
  echo "shared folder $SHARE not found - copy results/ and pcaps/ to Windows yourself"
fi
