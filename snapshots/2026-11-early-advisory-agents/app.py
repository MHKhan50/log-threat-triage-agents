import os
import streamlit as st
import requests
from dotenv import load_dotenv
from agents import run_pipeline

load_dotenv()
st.set_page_config(page_title="CyberShield WarAI", page_icon="🛡️", layout="wide")
st.title("🛡️ CyberShield WarAI")
st.caption("Defensive Cyber Threat Intelligence & Critical Infrastructure Resilience — research prototype")

with st.sidebar:
    st.header("Local model")
    base_url = st.text_input("Ollama URL", os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"))
    model = st.text_input("Model", os.getenv("OLLAMA_MODEL", "qwen2.5:7b"))
    st.info("Local inference via Ollama; no network scanning is performed.")
    if st.button("Check Ollama connection"):
        try:
            r = requests.get(base_url.rstrip("/") + "/api/tags", timeout=5)
            r.raise_for_status()
            st.success("Ollama is reachable.")
            st.write(", ".join(m.get("name", "") for m in r.json().get("models", [])))
        except Exception as e:
            st.error(f"Could not connect: {e}")

sample = """[SYNTHETIC LAB LOG — NOT FROM A REAL NETWORK]
2026-01-10T10:02:00Z host=lab-workstation-01 event=failed_login count=8
2026-01-10T10:04:00Z host=lab-workstation-01 event=successful_login account=test-user
2026-01-10T10:07:00Z host=lab-file-server-01 event=backup_job status=failed
2026-01-10T10:15:00Z host=lab-workstation-01 event=endpoint_alert severity=medium
"""
text = st.text_area("Paste a public advisory and/or synthetic lab logs", value=sample, height=230)
if st.button("Run defensive analysis", type="primary"):
    if not text.strip():
        st.warning("Please enter advisory text or synthetic logs.")
    else:
        with st.spinner("Running the five defensive analysis stages through Ollama..."):
            try:
                st.session_state["report"] = run_pipeline(text, base_url, model)
            except Exception as e:
                st.error(f"Analysis failed: {e}")

if "report" in st.session_state:
    st.subheader("Defensive incident assessment")
    st.markdown(st.session_state["report"])
    st.download_button("Download Markdown report", st.session_state["report"],
                       file_name="cybershield_incident_report.md",
                       mime="text/markdown")
