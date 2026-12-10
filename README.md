# 🛡️ LLM Data Leak Guard

**Master 2 Cybersecurity Project — Detection of Sensitive Data Leakage in LLM Applications**

## 📖 Overview
This project is a Proof of Concept (PoC) of a security pipeline (Proxy) designed to protect sensitive data (PII, API keys, medical data) before sending it to an external Large Language Model (LLM).

It implements a multi-layered defense:
- **Input Filter:** Deterministic detection (Regex) + Contextual detection (Simulated NER).
- **Pseudonymization:** Replaces sensitive data with reversible placeholders (e.g., `[EMAIL_1]`).
- **Output Filter:** Detects and blocks Prompt Injections and data leaks before they reach the user.

## 📂 Project Structure
- `app.py`: The Streamlit web interface.
- `pipeline.py`: The core security logic (Detection, Pseudonymization, Output Filtering).
- `test_core.py`: Unit tests to validate the security functions.
- `requirements.txt`: Python dependencies.


## 🚀 How to run the prototype locally
1. Clone the repository:
   ```bash
   git clone https://github.com/lyna-bentarzi/llm-data-leak-guard.git

   pip install -r requirements.txt

   py -m streamlit run app.py

    Built With
    Python 3
 
    Streamlit

    Pandas
