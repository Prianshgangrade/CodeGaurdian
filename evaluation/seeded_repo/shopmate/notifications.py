"""Customer notifications."""

import json
import smtplib
import time


def send_email(to, subject, body, retries=3):
    attempt = 0
    while attempt < retries:
        try:
            server = smtplib.SMTP("localhost")
            server.sendmail("noreply@shopmate.test", to, "Subject: %s\n\n%s" % (subject, body))
            server.quit()
            return True
        except OSError:
            attempt += 1
            time.sleep(2)
    return False


def send_sms(to, subject, body, retries=3):
    attempt = 0
    while attempt < retries:
        try:
            server = smtplib.SMTP("localhost")
            server.sendmail("sms@shopmate.test", to, "Subject: %s\n\n%s" % (subject, body))
            server.quit()
            return True
        except OSError:
            attempt += 1
            time.sleep(2)
    return False
