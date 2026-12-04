import os,json,streamlit as st,requests
from dotenv import load_dotenv
from agents import run_pipeline
from analysis import parse_logs,baseline_flags
load_dotenv();st.set_page_config(page_title="CyberShield WarAI",page_icon="🛡️",layout="wide")
st.title("🛡️ CyberShield WarAI");st.caption("2 Dec build · Defensive cyber intelligence research prototype")
st.warning("Synthetic or explicitly authorised defensive data only. No active scanning or exploitation.")
with st.sidebar:
 url=st.text_input("Ollama URL",os.getenv("OLLAMA_BASE_URL","http://localhost:11434"))
 model=st.text_input("Model",os.getenv("OLLAMA_MODEL","qwen2.5:7b"))
 if st.button("Check Ollama"):
  try:
   r=requests.get(url.rstrip("/")+"/api/tags",timeout=5);r.raise_for_status();st.success("Connected")
   st.write([m.get("name") for m in r.json().get("models",[])])
  except Exception as e:st.error(str(e))
sample="[SYNTHETIC LAB LOG — NOT REAL]\nhost=lab-workstation-01 event=failed_login count=8\nhost=lab-file-server-01 event=backup_job status=failed"
source=st.text_area("Public advisory or synthetic lab logs",sample,height=170)
events=parse_logs(source);st.subheader("Heuristic review flags (not a verdict)")
st.json({"events":events,"flags":baseline_flags(events)})
if st.button("Run five-agent defensive analysis",type="primary"):
 try:
  with st.spinner("Running local agents..."):st.session_state.result=run_pipeline(source,url,model)
 except Exception as e:st.error(str(e))
if "result" in st.session_state:
 st.json(st.session_state.result)
 st.download_button("Download JSON",json.dumps(st.session_state.result,indent=2),"cybershield_report.json","application/json")
