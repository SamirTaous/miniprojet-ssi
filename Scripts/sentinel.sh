  GNU nano 8.4                                  sentinel.sh
#!/bin/bash
# Script Sentinel pour bloquer un attaquant après alerte Snort

LOG_FILE="/var/log/snort/alert"
ALERT_MSG="NMAP TCP SYN SCAN DETECTED"
IPTABLES_CHAIN="FORWARD"

# Boucle de surveillance du fichier de log
tail -fn0 $LOG_FILE | while read line ; do
    if echo "$line" | grep -q "$ALERT_MSG"; then
        # Extraire l'IP source (la 4ème colonne après la date/heure)
        SRC_IP=$(echo "$line" | awk '{print $4}' | cut -d':' -f1)

        # Bloquer l'IP source dans Iptables
        echo "ALERTE CRITIQUE : IP $SRC_IP détectée. Blocage immédiat..."
        /usr/sbin/iptables -I $IPTABLES_CHAIN 1 -s $SRC_IP -j DROP

        # On sort de la boucle après le blocage
        exit 0
    fi
done













