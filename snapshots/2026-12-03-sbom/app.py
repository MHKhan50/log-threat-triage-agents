import json
import streamlit as st
from sbom import build_inventory

st.set_page_config(page_title="CyberShield — Dependency Inventory", layout="wide")
st.title("CyberShield WarAI — Software Dependency Inventory")
st.caption("Read-only local manifest analysis. No packages are downloaded or installed.")

manifest = st.text_area("Paste requirements.txt content",
    "streamlit>=1.35,<2.0\nrequests\nPyYAML==6.0.2\nrequests>=2.31\n", height=200)

if st.button("Generate SBOM-lite inventory"):
    st.session_state["sbom_result"] = build_inventory(manifest)

result = st.session_state.get("sbom_result")
if result:
    st.metric("Declared package entries", result["package_count"])
    st.subheader("Dependency inventory")
    st.dataframe(result["packages"], use_container_width=True)
    st.subheader("Review flags")
    st.write("Unversioned / unconstrained:", result["unversioned_or_unconstrained"])
    st.write("Duplicate declarations:", result["duplicates"])
    if result["notes"]:
        st.write("Skipped / unparsed lines:", result["notes"])
    st.info(result["limitations"])
    st.download_button("Download SBOM-lite JSON", json.dumps(result, indent=2),
                       "cybershield_sbom_lite.json", "application/json")
