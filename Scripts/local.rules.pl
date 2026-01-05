# $Id: local.rules,v 1.11 2004/07/23 20:15:44 bmc Exp $
# ----------------
# LOCAL RULES
# ----------------
# This file intentionally does not come with signatures.  Put your local
# additions here.

# T7.1 : Détection de Scan de Ports (Nmap TCP SYN Scan)
alert tcp $EXTERNAL_NET any -> $HOME_NET any \
    (msg:"[CUSTOM] NMAP TCP SYN SCAN DETECTED"; flags:S; flow:to_server; \
     detection_filter:track by_src, count 10, seconds 60; sid:1000001; rev:1;)

# T7.2 : Brute Force SSH
alert tcp any any -> any 22 (msg:"[CUSTOM] SSH CONNECTION DETECTED"; content:"SSH-"; nocase; sid:10000>


# T7.3 : Détection d'Attaque Web (Tentative d'accès à un chemin interdit)
alert tcp $EXTERNAL_NET any -> $DMZ_NET $HTTP_PORTS \
    (msg:"[CUSTOM] WEB DIRECTORY TRAVERSAL TENTATIVE"; \
     flow:to_server,established; content:"../"; nocase; \
     sid:1000003; rev:1;)
