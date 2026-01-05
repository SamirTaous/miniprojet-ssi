#!/usr/bin/python3

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import Node, Controller
from mininet.cli import CLI
from mininet.log import setLogLevel, info
import time
import os

# Global dictionary to track results for the final report
TEST_RESULTS = {}

class LinuxRouter(Node):
    def config(self, **params):
        super(LinuxRouter, self).config(**params)
        self.cmd('sysctl -w net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl -w net.ipv4.ip_forward=0')
        super(LinuxRouter, self).terminate()

class SecuTopo(Topo):
    def build(self):
        fw = self.addNode('fw', cls=LinuxRouter, ip=None)
        s1 = self.addSwitch('s1') # WAN
        s2 = self.addSwitch('s2') # DMZ
        s3 = self.addSwitch('s3') # LAN

        attacker = self.addHost('h_wan', ip='192.168.100.10/24', defaultRoute='via 192.168.100.1')
        self.addLink(attacker, s1)
        self.addLink(s1, fw, intfName2='fw-eth0')

        srv_web = self.addHost('srv_web', ip='10.0.10.10/24', defaultRoute='via 10.0.10.1')
        self.addLink(srv_web, s2)
        self.addLink(s2, fw, intfName2='fw-eth1')

        admin = self.addHost('h_admin', ip='10.0.20.10/24', defaultRoute='via 10.0.20.1')
        self.addLink(admin, s3)
        self.addLink(s3, fw, intfName2='fw-eth2')

def configure_network(net):
    info('\n*** Configuration des IPs et Routes ***\n')
    net['fw'].cmd('ip addr add 192.168.100.1/24 dev fw-eth0')
    net['fw'].cmd('ip addr add 10.0.10.1/24 dev fw-eth1')
    net['fw'].cmd('ip addr add 10.0.20.1/24 dev fw-eth2')
    for i in range(3):
        net['fw'].cmd(f'ip link set fw-eth{i} up')
    net['fw'].cmd('sysctl -w kernel.printk="7 4 1 7"')

def configure_firewall(net):
    info('\n*** Application des Règles de Sécurité (IPTABLES) ***\n')
    fw = net['fw']
    fw.cmd('iptables -F')
    fw.cmd('iptables -X')
    fw.cmd('iptables -P FORWARD DROP')
    fw.cmd('iptables -P INPUT DROP')
    fw.cmd('iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
    fw.cmd('iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT')
    fw.cmd('iptables -A FORWARD -i fw-eth0 -o fw-eth1 -p tcp --dport 443 -j ACCEPT')
    fw.cmd('iptables -A FORWARD -i fw-eth0 -o fw-eth1 -p tcp --dport 80 -j ACCEPT')
    fw.cmd('iptables -A INPUT -p udp --dport 1194 -j ACCEPT')
    fw.cmd('iptables -A FORWARD -i tun+ -j ACCEPT')
    fw.cmd('iptables -A FORWARD -o tun+ -j ACCEPT')
    fw.cmd('iptables -A INPUT -i tun+ -p tcp --dport 22 -j ACCEPT')
    fw.cmd('iptables -A FORWARD -j LOG --log-prefix "FW-DROP: " --log-level 4')
    fw.cmd('iptables -A INPUT -j LOG --log-prefix "FW-DROP: " --log-level 4')

def start_services(net):
    info('\n*** Démarrage des Services ***\n')
    net['fw'].cmd('/usr/sbin/sshd -o PasswordAuthentication=no')
    net['srv_web'].cmd('python3 /root/https_server.py &')
    net['fw'].cmd('openvpn --config /etc/openvpn/server.conf &')
    # ADDED: Start Snort IDS
    net['fw'].cmd('snort -c /etc/snort/snort.conf -i fw-eth0 -A full -q &')
    time.sleep(3)

def run_tests(net):
    info('\n' + '='*55 + '\n')
    info('       EXÉCUTION DES TESTS DE SÉCURITÉ\n')
    info('='*55 + '\n')

    # T1.2 - Connectivité intra-zone
    res = net['h_admin'].cmd('ping -c 2 10.0.20.1')
    TEST_RESULTS['T1.2'] = 'SUCCESS' if '0% packet loss' in res else 'FAILURE'
    info(f'[T1.2] Ping LAN (h_admin -> Gateway): {TEST_RESULTS["T1.2"]}\n')

    # T1.3 / T2.3 - Isolation Inter-zones
    res = net['h_wan'].cmd('nmap -PN -p 22,80 10.0.20.10')
    TEST_RESULTS['T2.3'] = 'SUCCESS' if 'filtered' in res else 'FAILURE'
    info(f'[T1.3/T2.3] Scan WAN -> LAN (Interdiction): {TEST_RESULTS["T2.3"]}\n')

    # T3.1 / T4.1 - DMZ et Chiffrement Web
    res = net['h_wan'].cmd('curl -k -s -o /dev/null -w "%{http_code}" https://10.0.10.10')
    TEST_RESULTS['T3.1'] = 'SUCCESS' if '200' in res else 'FAILURE'
    info(f'[T3.1/T4.1] Accès HTTPS DMZ: {TEST_RESULTS["T3.1"]}\n')

    # T5.2 - Connexion VPN
    info('[T5.2] Établissement VPN sur h_admin... ')
    net['h_admin'].cmd('openvpn --config /root/client_admin.ovpn --daemon --float')
    time.sleep(8) # Wait for tunnel
    
    if 'tun0' in net['h_admin'].cmd('ip addr show'):
        TEST_RESULTS['T5.2'] = 'SUCCESS'
        info('ACTIF\n')

        # T6.3 - SSH via VPN
        res = net['h_admin'].cmd('ssh -i /root/.ssh/id_admin_vpn root@10.8.0.1 "echo ACCÈS_AUTORISÉ"')
        TEST_RESULTS['T6.3'] = 'SUCCESS' if 'AUTORISÉ' in res else 'FAILURE'
        info(f'[T6.3] SSH via VPN: {TEST_RESULTS["T6.3"]}\n')

        # NEW TEST: T6.1 - Password Authentication Refusal
        res = net['h_admin'].cmd('ssh -o PreferredAuthentications=password root@10.8.0.1 exit')
        TEST_RESULTS['T6.1'] = 'SUCCESS' if 'Permission denied' in res else 'FAILURE'
        info(f'[T6.1] SSH Refus Mot de Passe: {TEST_RESULTS["T6.1"]}\n')
    else:
        TEST_RESULTS['T5.2'] = 'FAILURE'
        info('ÉCHEC\n')

    # NEW TEST: T7.1 - IDS Snort Detection
    info('[T7.1] Test Détection IDS (NMAP Scan): ')
    net['h_wan'].cmd('nmap -sS -p 80 10.0.10.10')
    time.sleep(2)
    res = net['fw'].cmd('tail -n 20 /var/log/snort/alert')
    TEST_RESULTS['T7.1'] = 'SUCCESS' if 'NMAP' in res.upper() else 'FAILURE'
    info(f'{TEST_RESULTS["T7.1"]}\n')

    # T2.4 - Journalisation
    net['h_wan'].cmd('ping -c 1 10.0.20.10')
    logs = net['fw'].cmd('dmesg | grep "FW-DROP" | tail -n 1')
    TEST_RESULTS['T2.4'] = 'SUCCESS' if 'FW-DROP' in logs else 'FAILURE'
    info(f'[T2.4] Vérification Logs FW-DROP: {TEST_RESULTS["T2.4"]}\n')

def print_final_report():
    print("\n" + "="*60)
    print("         RAPPORT FINAL DE CONFORMITÉ SÉCURITÉ")
    print("="*60)
    for test, status in sorted(TEST_RESULTS.items()):
        icon = "✅" if status == 'SUCCESS' else "❌"
        print(f"{icon} [{test}] : {status}")
    print("="*60 + "\n")

def run():
    topo = SecuTopo()
    net = Mininet(topo=topo, controller=Controller)
    net.start()
    
    configure_network(net)
    configure_firewall(net)
    start_services(net)
    
    try:
        run_tests(net)
        print_final_report()
    finally:
        info('\n*** Arrêt de la simulation ***\n')
        # Cleanup processes
        net['fw'].cmd('killall snort openvpn sshd')
        net['h_admin'].cmd('killall openvpn')
        net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    run()