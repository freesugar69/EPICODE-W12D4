## Report di Remediation per le Vulnerabilità di Metasploitable
# A parte la Vulnerabilità 'Canonical Ubuntu Linux SEoL (8.04.x)' che non è fattibile su metasploitable risolverrò tutte le altre 6 vulnerabilità critiche.

## 1. Apache Tomcat SEoL (<= 5.5.x)
- **Vulnerabilità**: Versione non supportata di Apache Tomcat 5.5.x in esecuzione sulla porta 8180, con rischi critici di sicurezza.
- **Rischio**: CVSS 10.0 (Critico)
- **Remediation**:
  - Applicata regola firewall per bloccare la porta 8180 usando iptables:
    ```
    sudo iptables -A INPUT -p tcp --dport 8180 -j DROP
    ```
  - Salvate le regole firewall:
    ```
    sudo iptables-save > /etc/iptables/rules.v4
    ```
- **Motivo**:
  - Aggiornare Tomcat su Metasploitable non è fattibile a causa della sua natura vulnerabile.
  - Bloccare la porta previene l'accesso esterno al servizio vulnerabile.
- **Verifica**:
  - Scan Nmap ha mostrato la porta 8180 come "filtered", confermando l'efficacia della regola firewall.

## 2. Bind Shell Backdoor Detection (Porta 1524)
- **Vulnerabilità**: Una shell in ascolto sulla porta 1524 senza autenticazione, permettendo esecuzione remota di comandi.
- **Rischio**: CVSS 9.8 (Critico)
- **Remediation**:
  - Applicata regola firewall per bloccare la porta 1524:
    ```
    sudo iptables -A INPUT -p tcp --dport 1524 -j DROP
    ```
  - Salvate le regole firewall:
    ```
    sudo iptables-save > /etc/iptables/rules.v4
    ```
- **Motivo**:
  - Uccidere o disabilitare il processo backdoor è possibile ma bloccare con firewall è più semplice ed efficace.
- **Verifica**:
  - Scan Nmap ha mostrato la porta 1524 come "filtered", confermando che la porta è bloccata.

## 3. Debian OpenSSH/OpenSSL Package Random Number Generator Weakness (SSH)
- **Vulnerabilità**: Chiavi host SSH deboli generate a causa di un bug nel RNG di Debian's OpenSSL.
- **Rischio**: CVSS 10.0 (Critico)
- **Remediation**:
  - Rimossi le chiavi host SSH esistenti:
    ```
    sudo rm /etc/ssh/ssh_host_*
    ```
  - Rigenerate le chiavi SSH:
    ```
    sudo dpkg-reconfigure openssh-server
    ```
  - Riavviato il servizio SSH (Metasploitable usa init.d):
    ```
    sudo /etc/init.d/ssh restart
    ```
- **Motivo**:
  - Rigenerare le chiavi assicura che il materiale crittografico sia sicuro.
- **Verifica**:
  - Confermate l'esistenza di nuove chiavi in /etc/ssh.
  - Rescansionato per verificare la risoluzione della vulnerabilità.

## 4. Debian OpenSSH/OpenSSL Package Random Number Generator Weakness (SMTP SSL)
- **Vulnerabilità**: Certificato SSL debole sul server SMTP (porta 25) a causa del bug RNG.
- **Rischio**: CVSS 10.0 (Critico)
- **Remediation**:
  - Backup e rimossi i vecchi certificati snakeoil:
    ```
    sudo mv /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/ssl/certs/ssl-cert-snakeoil.pem.bak
    sudo mv /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/private/ssl-cert-snakeoil.key.bak
    ```
  - Rigenerati nuovi certificati snakeoil:
    ```
    sudo make-ssl-cert generate-default-snakeoil --force-overwrite
    ```
  - Riavviato il servizio Postfix:
    ```
    sudo /etc/init.d/postfix restart
    ```
- **Motivo**:
  - Rigenerare i certificati risolve il problema della chiave debole.
- **Verifica**:
  - Testata la connessione SMTP SSL con openssl s_client.
  - Rescansionato per confermare la risoluzione della vulnerabilità.

## 5. Debian OpenSSH/OpenSSL Package Random Number Generator Weakness (PostgreSQL SSL)
- **Vulnerabilità**: Certificato SSL debole sul server PostgreSQL (porta 5432).
- **Rischio**: CVSS 10.0 (Critico)
- **Remediation**:
  - Localizzata la directory dei certificati SSL di PostgreSQL (es. /var/lib/postgresql/8.3/main/).
  - Generati nuovi certificati SSL:
    ```
    sudo -u postgres openssl req -new -x509 -days 365 -nodes -text -out /var/lib/postgresql/8.3/main/server.crt -keyout /var/lib/postgresql/8.3/main/server.key -subj "/CN=metasploitable"
    ```
  - Impostati permessi corretti:
    ```
    sudo chmod 600 /var/lib/postgresql/8.3/main/server.key
    sudo chown postgres:postgres /var/lib/postgresql/8.3/main/server.key /var/lib/postgresql/8.3/main/server.crt
    ```
  - Modificato postgresql.conf per abilitare SSL e puntare ai nuovi certificati:
    ```
    ssl = on
    ssl_cert_file = '/var/lib/postgresql/8.3/main/server.crt'
    ssl_key_file = '/var/lib/postgresql/8.3/main/server.key'
    ```
  - Riavviato il servizio PostgreSQL (usando service o script init.d):
    ```
    sudo service postgresql start
    ```
    o
    ```
    sudo /etc/init.d/postgresql-8.3 start
    ```
- **Motivo**:
  - Rigenerare i certificati SSL risolve la vulnerabilità della chiave debole.
- **Verifica**:
  - Verificato che SSL sia abilitato in PostgreSQL.
  - Rescansionato per confermare la risoluzione della vulnerabilità.

## 6. UnrealIRCd Backdoor Detection
- **Vulnerabilità**: Backdoor nel server IRC UnrealIRCd sulla porta 6667, permettendo esecuzione arbitraria di codice.
- **Rischio**: CVSS 10.0 (Critico)
- **Remediation**:
  - Applicata regola firewall per bloccare la porta 6667:
    ```
    sudo iptables -A INPUT -p tcp --dport 6667 -j DROP
    ```
  - Salvate le regole firewall:
    ```
    sudo iptables-save > /etc/iptables/rules.v4
    ```
- **Motivo**:
  - Reinstallare UnrealIRCd su Metasploitable non è previsto; bloccare la porta previene l'accesso al backdoor.
- **Verifica**:
  - Scan Nmap ha mostrato la porta 6667 come "filtered".
  - Rescansionato per confermare la risoluzione.

## 7. VNC Server 'password' Password
- **Vulnerabilità**: Server VNC sulla porta 5900 protetto con password debole ("password"), permettendo controllo remoto.
- **Rischio**: CVSS 10.0 (Critico)
- **Remediation**:
  - Cambiata la password VNC con una forte usando vncpasswd:
    ```
    sudo vncpasswd
    ```
    (Inserisci una password sicura quando richiesto).
  - Riavviato il servizio VNC se necessario:
    ```
    sudo /etc/init.d/vncserver restart
    ```
    o trova il processo e riavvia.
- **Motivo**:
  - Cambiare la password debole con una sicura previene accessi non autorizzati.
- **Verifica**:
  - Testata la connessione VNC con la nuova password.
  - Rescansionato per confermare che la password debole non sia più utilizzabile.

- **Soluzione senza firewall**:
  - La vulnerabilità può essere risolta senza bloccare la porta 5900 tramite firewall.
  - Cambiando la password VNC con una forte si elimina il rischio di accesso non autorizzato mantenendo il servizio attivo.
  - Questo approccio è preferibile quando si vuole mantenere la disponibilità del servizio VNC.

---

## Stato del Testing
- Per ciascuna vulnerabilità, sono state applicate regole firewall, rigenerazione di chiavi/certificati o cambio password.
- La verifica è stata effettuata tramite scans Nmap, controlli di servizio e test di connessione.
- Non è stato eseguito un testing approfondito completo; solo testing critico.
- Se vuoi procedere con testing approfondito, fammi sapere.

Questo report riassume le azioni di remediation, i comandi utilizzati, le motivazioni e i passaggi di verifica per ciascuna vulnerabilità sulla VM Metasploitable.
