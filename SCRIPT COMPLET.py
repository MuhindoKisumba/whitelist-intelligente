############################################################
# SMART WHITELIST ENGINE (ANTI FALSE POSITIVE)
############################################################

import pandas as pd
from datetime import datetime, timedelta

############################################################
# CONFIGURATION
############################################################

class WhitelistConfig:

    # IP autorisées manuellement
    STATIC_WHITELIST = [
        "127.0.0.1",
        "192.168.1.1"
    ]

    TRUST_SCORE_THRESHOLD = 0.7

    HISTORY_WINDOW_DAYS = 7

############################################################
# SMART WHITELIST
############################################################

class SmartWhitelist:

    def __init__(self):

        self.history = []

    ########################################################
    # ADD HISTORY
    ########################################################

    def add_event(self, ip, event_type):

        self.history.append({
            "ip": ip,
            "event": event_type,
            "timestamp": datetime.now()
        })

    ########################################################
    # COMPUTE TRUST SCORE
    ########################################################

    def compute_trust_score(self, ip):

        now = datetime.now()

        events = [
            e for e in self.history
            if e["ip"] == ip and
               e["timestamp"] > now - timedelta(days=WhitelistConfig.HISTORY_WINDOW_DAYS)
        ]

        if len(events) == 0:
            return 0

        success = sum(1 for e in events if "success" in e["event"])
        failed = sum(1 for e in events if "failed" in e["event"])

        total = success + failed

        if total == 0:
            return 0

        score = success / total

        return score

    ########################################################
    # DECISION
    ########################################################

    def is_whitelisted(self, ip):

        # 1. whitelist statique
        if ip in WhitelistConfig.STATIC_WHITELIST:
            return True

        # 2. scoring dynamique
        score = self.compute_trust_score(ip)

        if score >= WhitelistConfig.TRUST_SCORE_THRESHOLD:
            return True

        return False

############################################################
# INTEGRATION AVEC AUTO RESPONSE
############################################################

class SecureAutoResponder:

    def __init__(self, alerts_df, whitelist):

        self.alerts_df = alerts_df
        self.whitelist = whitelist

    def respond(self):

        print("[INFO] Smart response started")

        for _, row in self.alerts_df.iterrows():

            ip = row["ip"]

            ################################################
            # CHECK WHITELIST
            ################################################
            if self.whitelist.is_whitelisted(ip):

                print(f"[SAFE] IP whitelisted: {ip}")
                continue

            ################################################
            # BLOCK
            ################################################
            print(f"[BLOCK] Suspicious IP: {ip}")

            # Ici tu peux appeler ton BlockEngine
            # BlockEngine.block(ip)

        print("[INFO] Smart response finished")

############################################################
# EXEMPLE
############################################################

if __name__ == "__main__":

    whitelist = SmartWhitelist()

    # Historique simulé
    whitelist.add_event("192.168.1.100", "ssh_success")
    whitelist.add_event("192.168.1.100", "ssh_success")
    whitelist.add_event("192.168.1.100", "ssh_failed")

    whitelist.add_event("10.0.0.5", "ssh_failed")
    whitelist.add_event("10.0.0.5", "ssh_failed")

    alerts = pd.DataFrame([
        {"ip": "192.168.1.100", "type": "Brute Force SSH"},
        {"ip": "10.0.0.5", "type": "Brute Force SSH"}
    ])

    responder = SecureAutoResponder(alerts, whitelist)
    responder.respond()
