import json
import streamlit as st
from baseline_audit import compare_configs

st.set_page_config(page_title="CyberShield WarAI — Baseline Auditor", layout="wide")
st.title("CyberShield WarAI — Defensive Configuration Baseline Auditor")
st.caption("Read-only comparison. Use authorized snapshots only; never paste secrets.")

baseline_sample = """# Approved baseline
ssh_root_login=no
firewall_enabled=yes
audit_logging=yes
backup_encryption=yes
"""
current_sample = """# Current snapshot
ssh_root_login=yes
firewall_enabled=yes
audit_logging=yes
endpoint_monitoring=yes
backup_encryption=yes
"""
baseline = st.text_area("Approved baseline (key=value)", baseline_sample, height=180)
current = st.text_area("Current configuration (key=value)", current_sample, height=180)

if st.button("Compare snapshots"):
    try:
        result = compare_configs(baseline, current)
        st.session_state["audit_result"] = result
    except ValueError as exc:
        st.error(str(exc))

result = st.session_state.get("audit_result")
if result:
    for heading in ("added", "removed", "changed"):
        st.subheader(heading.title())
        st.json(result[heading])
    st.info(result["review_note"])
    st.download_button("Download audit JSON", json.dumps(result, indent=2),
                       "cybershield_baseline_audit.json", "application/json")
