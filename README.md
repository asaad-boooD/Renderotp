# Renderotp

Registration bot with stealth + captcha solving (2captcha).

## Deploy on Render
1. New -> Background Worker -> Docker
2. Env var: TWOCAPTCHA_API_KEY=xxxxxxxx
3. Region: Frankfurt

## Local test
pip install -r requirements.txt
playwright install chromium
export TWOCAPTCHA_API_KEY=xxx
python main.py

## Output
- otp_ready.png
- after_submit.png
