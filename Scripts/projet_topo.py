#!/usr/bin/python3

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import Node, Controller
from mininet.cli import CLI
from mininet.log import setLogLevel, info
import time

# --- Classe pour le Routeur/Pare-feu ---
class LinuxRouter(Node):
    "Un noeud Linux configuré pour agir comme un routeur (IP Forwarding)"
    
    def config(self, **params):
        super(LinuxRouter, self).config(**params)
        # Activation du routage IPv4 au niveau du kernel
        self.cmd('sysctl -w net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl -w net.ipv4.ip_forward=0')
        super(LinuxRouter, self).terminate()

# --- Définition de la Topologie du Projet ---
class SecuTopo(Topo):
    "Architecture réseau : WAN - DMZ - LAN interconnectés par un Pare-feu central"

    def build(self):
        
        # 1. Création du noeud central (Pare-feu)
        fw = self.addNode('fw', cls=LinuxRouter, ip=None)

        # 2. Création des commutateurs pour chaque zone
        s1 = self.addSwitch('s1') # Zone WAN (Internet)
        s2 = self.addSwitch('s2') # Zone DMZ (Serveurs)
        s3 = self.addSwitch('s3') # Zone LAN (Interne)

        # 3. Création des hôtes et des liens
        
        # --- ZONE WAN (Simulateur d'attaquant externe) ---
        # Réseau 192.168.100.0/24
        attacker = self.addHost('h_wan', ip='192.168.100.10/24', 
                                defaultRoute='via 192.168.100.1')
        self.addLink(attacker, s1)
        self.addLink(s1, fw, intfName2='fw-eth0') 

        # --- ZONE DMZ (Services exposés) ---
        # Réseau 10.0.10.0/24
        srv_web = self.addHost('srv_web', ip='10.0.10.10/24', 
                               defaultRoute='via 10.0.10.1')
        self.addLink(srv_web, s2)
        self.addLink(s2, fw, intfName2='fw-eth1')

        # --- ZONE LAN (Administration et Interne) ---
        # Réseau 10.0.20.0/24
        admin = self.addHost('h_admin', ip='10.0.20.10/24', 
                             defaultRoute='via 10.0.20.1')
        self.addLink(admin, s3)
        self.addLink(s3, fw, intfName2='fw-eth2')

# --- Fonction de validation de connectivité ---
def ping_clean(net):
    info('\n*** Validation de la connectivité initiale (Test Ping) ***\n')
    hosts = net.hosts
    # Liste des machines cibles pour les tests
    targets = [h for h in hosts if h.name in ['h_wan', 'srv_web', 'h_admin', 'fw']]
    
    for src in targets:
        for dst in targets:
            if src != dst:
                # Détermination de l'IP cible (gestion des interfaces multiples du FW)
                ip_dst = dst.IP()
                if dst.name == 'fw': 
                    if '192.168.100' in src.IP(): ip_dst = '192.168.100.1'
                    elif '10.0.10' in src.IP(): ip_dst = '10.0.10.1'
                    elif '10.0.20' in src.IP(): ip_dst = '10.0.20.1'

                # Exécution d'un ping numérique (-n) pour éviter les erreurs DNS
                result = src.cmd('ping -n -c 1 -W 1', ip_dst)
                
                if '100% packet loss' in result:
                    info(f'{src.name} -> {dst.name} ({ip_dst}) : [ ECHEC ]\n')
                else:
                    info(f'{src.name} -> {dst.name} ({ip_dst}) : [ SUCCES ]\n')

# --- Exécution principale ---
def run():
    topo = SecuTopo()
    # Instanciation du réseau avec un contrôleur par défaut pour les switchs
    net = Mininet(topo=topo, controller=Controller)
    
    info('\n*** Démarrage de la simulation Mininet ***\n')
    net.start()
    
    info('*** Attente de stabilisation du réseau (2 sec)...\n')
    time.sleep(2)
    
    info('\n*** Configuration des interfaces du Pare-feu (iproute2) ***\n')
    
    # Interface WAN (fw-eth0)
    net['fw'].cmd('ip addr flush dev fw-eth0')
    net['fw'].cmd('ip addr add 192.168.100.1/24 dev fw-eth0')
    net['fw'].cmd('ip link set fw-eth0 up')
    
    # Interface DMZ (fw-eth1)
    net['fw'].cmd('ip addr flush dev fw-eth1')
    net['fw'].cmd('ip addr add 10.0.10.1/24 dev fw-eth1')
    net['fw'].cmd('ip link set fw-eth1 up')
    
    # Interface LAN (fw-eth2)
    net['fw'].cmd('ip addr flush dev fw-eth2')
    net['fw'].cmd('ip addr add 10.0.20.1/24 dev fw-eth2')
    net['fw'].cmd('ip link set fw-eth2 up')

    # Confirmation de l'activation du routage
    net['fw'].cmd('sysctl -w net.ipv4.ip_forward=1')

    # Lancement des tests de connectivité
    ping_clean(net)

    info('\n*** Lancement de la CLI Mininet ***\n')
    CLI(net)
    
    info('\n*** Arrêt de la simulation ***\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    run()
