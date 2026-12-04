import json
from collections import Counter
import streamlit as st
from normalizer import build_timeline

st.set_page_config(page_title="CyberShield WarAI — Log Timeline", layout="wide")
st.title("CyberShield WarAI — Defensive Log Timeline")
st.caption("Day 3 prototype • Synthetic or authorized logs only.")

sample = """timestamp=2026-12-03T09:12:00Z source=auth event=login user=analyst status=success asset=workstation-01
timestamp=2026-12-03T09:14:00Z source=backup event=job user=service status=failed asset=backup-node-02
timestamp=2026-12-03T09:18:00Z source=auth event=login user=operator status=failed asset=vpn-gateway-01
"""
raw = st.text_area("Paste synthetic / authorized key=value logs", value=sample, height=220)
if st.button("Build timeline"):
    result = build_timeline(raw)
    st.session_state["timeline_result"] = result

result = st.session_state.get("timeline_result")
if result:
    st.subheader("Chronological event timeline")
    if result["events"]:
        st.dataframe(result["events"], use_container_width=True)
        counts = Counter(event["status"] for event in result["events"])
        st.write("Event counts by status", dict(counts))
    else:
        st.info("No valid events were parsed.")
    if result["errors"]:
        st.warning("Some lines could not be parsed.")
        st.dataframe(result["errors"], use_container_width=True)
    st.download_button("Download normalized JSON",
        json.dumps(result, indent=2), "cybershield_timeline.json",
        "application/json")
