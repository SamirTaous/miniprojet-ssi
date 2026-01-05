import http.server, ssl

# Configuration HTTPS (Port 443)
server_address = ('10.0.10.10', 443)
httpd = http.server.HTTPServer(server_address, http.server.SimpleHTTPRequestHandler)

# Chargement des certificats (Utilisation du contexte SSL moderne)
try:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile='./server.crt', keyfile='./server.key')
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print("SUCCES : Serveur HTTPS actif sur le port 443 (Securise)")
    httpd.serve_forever()
except Exception as e:
    print(f"ERREUR au demarrage : {e}")
