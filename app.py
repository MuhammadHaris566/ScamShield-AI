import os
import io
import json
import time
import streamlit as st
from PIL import Image, UnidentifiedImageError

st.set_page_config(page_title='ScamShield AI', page_icon='🛡️', layout='wide')
for key in ('GEMINI_API_KEY', 'SAFE_BROWSING_API_KEY', 'GEMINI_MODEL'):
    try:
        if key in st.secrets:
            os.environ[key] = str(st.secrets[key])
    except (FileNotFoundError, KeyError):
        pass

st.markdown('''<style>
.block-container {max-width: 1100px; padding-top: 2rem;}
.hero {padding: 1.7rem; border-radius: 18px; background: #10243b; color: #f0f7ff; margin-bottom: 1.5rem;}
.hero h1 {color: #f0f7ff; margin:0; font-size: 2.3rem;}
.hero p {color:#b8d4e9; margin:.6rem 0 0;}
</style><div class="hero"><h1>🛡️ ScamShield AI</h1><p>Multilingual digital fraud assessment · Evidence before trust</p></div>''', unsafe_allow_html=True)
with st.sidebar:
    st.header('ScamShield AI')
    st.caption('Hackathon prototype · English / Urdu / Roman Urdu')
    st.markdown('**How it works**\n\n1. Analyze submitted content\n2. Check eligible URL reputation\n3. Retrieve prevention guidance\n4. Combine evidence and report risk')
    st.info('No known threat does not mean safe. Risk scores are heuristic, not probabilities.')
    if st.button('Clear report'):
        st.session_state.pop('assessment', None)
        st.rerun()

st.subheader('Analyze suspicious content')
st.caption('Use fictional or redacted content. Submitted text and images may be processed by Gemini; eligible URLs may be sent to Google Safe Browsing. Do not submit passwords, OTPs, personal identifiers or private documents.')
mode = st.radio('Input type', ['Message / email', 'Screenshot', 'URL'], horizontal=True)
with st.form('analysis_form'):
    message = ''
    upload = None
    if mode == 'Screenshot':
        upload = st.file_uploader('Upload a screenshot', type=['png','jpg','jpeg','webp'])
    else:
        message = st.text_area('Paste a message' if mode != 'URL' else 'Enter a complete HTTP or HTTPS URL', height=140 if mode != 'URL' else 90, max_chars=12000, placeholder='Enter redacted content here')
    consent = st.checkbox('I understand that external AI and reputation services may process this input.')
    submitted = st.form_submit_button('Analyze with ScamShield', type='primary', use_container_width=True)
if submitted:
    st.session_state.pop('assessment', None)
    if not consent:
        st.warning('Please confirm the processing notice.')
    elif not message.strip() and upload is None:
        st.warning('Please provide an input.')
    else:
        try:
            image = None
            if upload is not None:
                if upload.size > 8*1024*1024:
                    raise ValueError('Image too large')
                with Image.open(io.BytesIO(upload.getvalue())) as original:
                    if original.width * original.height > 20_000_000:
                        raise ValueError('Image dimensions too large')
                    image = original.convert('RGB')
                    image.thumbnail((2048,2048))
            if mode == 'URL':
                from urllib.parse import urlsplit
                parsed = urlsplit(message.strip())
                if parsed.scheme not in ('http','https') or not parsed.hostname or any(c.isspace() for c in message.strip()):
                    raise ValueError('Invalid URL')
            with st.spinner('Analyzing content and gathering evidence…'):
                from workflow import run_scamshield
                start = time.perf_counter()
                result = run_scamshield(message=message.strip(), image=image)
                st.session_state.assessment = {'report':result['advanced_report'], 'errors':result.get('errors',[]), 'elapsed':time.perf_counter()-start, 'extracted':result.get('screenshot_analysis',{}).get('extracted_text','')}
        except (ValueError, UnidentifiedImageError):
            st.error('Invalid input. Use a supported image under 8 MB or a complete HTTP(S) URL.')
        except Exception:
            st.error('Analysis could not complete. Check API configuration, dependencies and service availability.')

assessment = st.session_state.get('assessment')
if assessment:
    report = assessment['report']
    st.divider()
    st.subheader('Assessment report')
    level = report.get('risk_level','UNKNOWN')
    score = report.get('risk_score')
    status = report.get('verification_status','UNVERIFIED').replace('_',' ').title()
    a,b,c = st.columns(3)
    a.metric('Risk classification', level)
    b.metric('Risk indicator', 'N/A' if score is None else f'{score}/100')
    c.metric('Processing time', f"{assessment['elapsed']:.2f} s")
    if score is not None:
        st.progress(max(0,min(100,int(score))))
    notice = {'HIGH':st.error,'MEDIUM':st.warning,'LOW':st.info,'UNKNOWN':st.warning}.get(level,st.info)
    notice({'HIGH':'Strong warning signs detected. Verify independently before taking action.','MEDIUM':'Suspicious indicators detected. Verify independently.','LOW':'No strong warning signs identified; authenticity is not established.','UNKNOWN':'Insufficient evidence for a reliable classification.'}.get(level,'Assessment unavailable.'))
    st.text('URL reputation: '+status)
    st.text('Potential scam type: '+str(report.get('scam_type','Unconfirmed')))
    st.text(str(report.get('summary','')))
    if assessment['errors']:
        st.warning('Some analysis components failed; results may be incomplete.')
    left,right = st.columns(2)
    with left:
        st.markdown('### Warning signs')
        for item in report.get('warning_signs',[]): st.text('• '+str(item))
        if not report.get('warning_signs'): st.caption('No warning signs listed.')
    with right:
        st.markdown('### Recommended actions')
        for item in report.get('recommended_actions',[]): st.text('• '+str(item))
    with st.expander('Evidence and scoring', expanded=True):
        st.dataframe(report.get('evidence',[]), hide_index=True, use_container_width=True)
    with st.expander('Knowledge references'):
        st.caption('Curated prototype guidance; not independently verified official extracts.')
        for ref in report.get('references',[]):
            st.text(str(ref.get('title',''))+' — '+str(ref.get('source','')))
            st.text(str(ref.get('url','')))
    with st.expander('Agent execution trace and limitations'):
        for item in report.get('execution_trace',[]): st.text('→ '+str(item))
        for item in report.get('limitations',[]): st.text('• '+str(item))
    if assessment['extracted']:
        with st.expander('Extracted screenshot text'): st.text(assessment['extracted'])
    st.caption('Report may contain derived sensitive information. Store and share carefully.')
    st.download_button('Download JSON report', json.dumps(report,ensure_ascii=False,indent=2), file_name=report['report_id']+'.json', mime='application/json')
else:
    st.caption('Your assessment will appear here after analysis.')
st.divider()
st.caption('ScamShield AI · Educational noncommercial prototype · Not a guarantee of authenticity')
