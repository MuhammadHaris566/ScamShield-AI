# 🛡️ ScamShield AI

### Multilingual Agentic AI System for Intelligent Digital Fraud Detection and Prevention

**PakAngels GenAI & Agentic AI Training — Mid Hackathon | Cohort 12**

## 🌐 Live Application

- **Live Demo:** https://scamshield-agentic-ai.streamlit.app/
- **GitHub:** https://github.com/MuhammadHaris566/ScamShield-AI

## 📌 Project Overview

ScamShield AI is an intelligent, multilingual digital fraud assessment system designed to help users identify potential scams, phishing attempts, fraudulent messages, fake job offers, scholarship scams and suspicious URLs.

The system combines Generative AI, Agentic AI, Retrieval-Augmented Generation (RAG), multimodal analysis and external URL reputation verification to provide evidence-based risk assessments and actionable safety recommendations.

## 🎯 Problem Statement

Digital fraud is a growing challenge, particularly for individuals who lack cybersecurity awareness. Existing solutions may offer limited support for regional languages and may not provide understandable explanations of potential threats.

ScamShield AI addresses this challenge through an accessible, multilingual and explainable fraud assessment platform.

## ✨ Key Features

- Multilingual analysis: English, Urdu and Roman Urdu.
- Suspicious message and email analysis.
- Screenshot analysis and text extraction.
- URL structure and reputation analysis.
- LangGraph-based agentic orchestration.
- Retrieval-Augmented Generation.
- Advanced risk scoring from 0 to 100.
- HIGH, MEDIUM, LOW and UNKNOWN risk classifications.
- Evidence-based explanations.
- Personalized fraud prevention recommendations.
- Knowledge references and agent execution traces.
- Downloadable JSON assessment reports.
- Interactive Streamlit interface.

## 🧠 System Architecture

User Input (Text / Screenshot / URL)

↓

Agentic Orchestrator — LangGraph

↓

Text Analysis / Screenshot Analysis / URL Verification

↓

RAG Knowledge Retrieval — FAISS

↓

Evidence-Based Report Generation

↓

Advanced Risk Assessment Engine

↓

Streamlit Dashboard and Downloadable Report

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Backend development |
| Google Gemini | Generative AI and multimodal analysis |
| LangGraph | Agentic workflow orchestration |
| Sentence Transformers | Multilingual text embeddings |
| FAISS | Semantic knowledge retrieval |
| Google Safe Browsing API | URL reputation verification |
| Pydantic | Structured outputs and validation |
| Streamlit | Interactive frontend |
| GitHub | Source code management |
| Streamlit Community Cloud | Application hosting |

## 📊 Initial Performance Evaluation

The prototype was evaluated using 12 synthetic multilingual messages and three integrated system workflows.

| Metric | Initial Result |
|---|---:|
| Accuracy on conclusive predictions | 100% |
| Overall correct rate | 83.33% |
| Prediction coverage | 83.33% |
| English correct rate | 100% |
| Urdu correct rate | 100% |
| Roman Urdu correct rate | 50% |
| Average processing time | 4.63 seconds |
| System functionality checks | 7/11 passed |

These results represent the initial notebook evaluation before backend modularization. Two classification cases were inconclusive, and four integration checks failed. Further testing is required to establish real-world reliability and evaluate the deployed version.

## 📁 Project Structure

```
ScamShield-AI/
├── app.py
├── config.py
├── analysis.py
├── url_tools.py
├── knowledge.py
├── risk_engine.py
├── workflow.py
├── data/
├── evaluation/
├── tests/
├── .streamlit/
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## 🚀 Local Installation

Clone the repository:

```bash
git clone https://github.com/MuhammadHaris566/ScamShield-AI.git
cd ScamShield-AI
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create a `.env` file and configure your API credentials:

```env
GEMINI_API_KEY=your_api_key
SAFE_BROWSING_API_KEY=your_api_key
```

Run the application:

```bash
streamlit run app.py
```

Never commit actual API credentials to the repository.

## 🔒 Privacy and Responsible AI

- Suspicious websites are not directly opened by the application.
- API credentials are managed through environment variables or deployment secrets.
- Users should remove sensitive personal information before submitting content.
- Submitted content may be processed by external AI and reputation services.
- Risk scores are heuristic indicators, not calibrated fraud probabilities.
- A LOW risk classification does not guarantee authenticity.
- Knowledge retrieval provides general safety guidance rather than independent verification of specific claims.

## 🔮 Future Enhancements

- Larger independently annotated multilingual evaluation datasets.
- Improved Roman Urdu detection.
- Enhanced screenshot and document analysis.
- Additional verified cybersecurity knowledge sources.
- Improved risk calibration.
- Browser extension integration.
- Mobile application development.
- Real-time fraud reporting and awareness features.

## 👥 Development Team

Developed for the PakAngels GenAI & Agentic AI Training Mid Hackathon — Cohort 12.

**Team Leader:** Muhammad Haris

## ⚠️ Disclaimer

ScamShield AI is an educational, non-commercial hackathon prototype. It provides AI-assisted fraud assessments and does not guarantee the authenticity or safety of messages, websites or organizations.

---

**ScamShield AI — Evidence Before Trust.**
