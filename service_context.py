"""Contexto por porta/serviço: observação factual, sem confirmar vulnerabilidade.

Cada entrada descreve o serviço típico da porta, se costuma ser exposição sensível
(administração ou banco de dados que normalmente não deveriam ficar abertos à internet),
o motivo de revisar e um próximo passo. Nada aqui comprova falha: é orientação de revisão.
"""

# porta: (serviço, sensível, por que revisar, próximo passo)
KNOWN = {
    21: ('FTP', True, 'Transferência de arquivos, muitas vezes sem TLS e com login.',
         'Prefira SFTP/FTPS; restrinja o acesso e verifique se permite login anônimo.'),
    22: ('SSH', False, 'Acesso remoto ao sistema; alvo comum de tentativas de senha.',
         'Use chaves em vez de senha, limite IPs de origem e desative login de root.'),
    23: ('Telnet', True, 'Acesso remoto em texto puro, sem criptografia.',
         'Desative o Telnet e use SSH; nunca exponha à internet.'),
    25: ('SMTP', False, 'Envio de e-mail; pode permitir retransmissão se mal configurado.',
         'Confirme que não é open relay e que exige autenticação e TLS.'),
    53: ('DNS', False, 'Resolução de nomes; pode permitir transferência de zona.',
         'Bloqueie transferência de zona (AXFR) a clientes não autorizados.'),
    80: ('HTTP', False, 'Site sem criptografia.',
         'Redirecione para HTTPS e confira os cabeçalhos de segurança.'),
    110: ('POP3', False, 'Leitura de e-mail, por vezes sem TLS.',
          'Exija a variante com TLS (995) e autenticação.'),
    143: ('IMAP', False, 'Leitura de e-mail, por vezes sem TLS.',
          'Exija a variante com TLS (993) e autenticação.'),
    443: ('HTTPS', False, 'Site com criptografia.',
          'Revise protocolos/cifras TLS e os cabeçalhos de segurança.'),
    445: ('SMB', True, 'Compartilhamento de arquivos Windows; alvo frequente de ataques.',
          'Nunca exponha à internet; restrinja à rede interna e aplique correções.'),
    465: ('SMTP sobre TLS', False, 'Envio de e-mail com TLS.',
          'Confirme autenticação e que não é open relay.'),
    587: ('SMTP (submission)', False, 'Envio autenticado de e-mail.',
          'Confirme que exige autenticação e STARTTLS.'),
    993: ('IMAPS', False, 'Leitura de e-mail com TLS.', 'Confirme autenticação e TLS atual.'),
    995: ('POP3S', False, 'Leitura de e-mail com TLS.', 'Confirme autenticação e TLS atual.'),
    1433: ('SQL Server', True, 'Banco de dados; não deveria ficar aberto à internet.',
           'Restrinja a clientes autorizados por firewall; revise autenticação e TLS.'),
    1521: ('Oracle DB', True, 'Banco de dados exposto.',
           'Restrinja por firewall a clientes autorizados; revise autenticação.'),
    2375: ('Docker API', True, 'API do Docker sem TLS; pode dar controle do host.',
           'Nunca exponha; exija TLS e autenticação mútua.'),
    3306: ('MySQL/MariaDB', True, 'Banco de dados; não deveria ficar aberto à internet.',
           'Restrinja o bind/firewall a clientes autorizados; revise contas e TLS.'),
    3389: ('RDP', True, 'Área de trabalho remota do Windows; alvo frequente de ataques.',
           'Use VPN/gateway, limite IPs e ative autenticação em nível de rede (NLA).'),
    5432: ('PostgreSQL', True, 'Banco de dados; não deveria ficar aberto à internet.',
           'Restrinja listen_addresses/firewall; revise pg_hba, contas e TLS.'),
    5900: ('VNC', True, 'Área de trabalho remota, por vezes sem senha forte.',
           'Use túnel/VPN, exija senha forte e limite IPs de origem.'),
    6379: ('Redis', True, 'Cache/banco em memória, por padrão sem autenticação.',
           'Exija senha, ative bind local/firewall; nunca exponha à internet.'),
    8080: ('HTTP alternativo', False, 'Serviço web, muitas vezes painel ou proxy.',
           'Confira autenticação do painel e se deveria estar público.'),
    8443: ('HTTPS alternativo', False, 'Serviço web com TLS, muitas vezes painel.',
           'Confira autenticação do painel e se deveria estar público.'),
    9200: ('Elasticsearch', True, 'Índice de dados, por padrão sem autenticação.',
           'Exija autenticação, ative firewall; nunca exponha à internet.'),
    11211: ('Memcached', True, 'Cache em memória sem autenticação; usado em amplificação DDoS.',
            'Bind local/firewall; nunca exponha à internet.'),
    27017: ('MongoDB', True, 'Banco de dados; já causou grandes vazamentos quando exposto.',
            'Exija autenticação, ative bind local/firewall; revise contas.'),
}


def service_note(port):
    """Devolve (serviço, sensível, por que revisar, próximo passo) ou None."""
    return KNOWN.get(port)


def open_ports(text):
    """Extrai portas TCP abertas de uma saída estilo 'porta/tcp open serviço'."""
    import re
    portas = []
    for porta, servico in re.findall(r'(?m)^(\d+)/tcp\s+open\s*(.*)$', text or ''):
        numero = int(porta)
        if 0 < numero < 65536:
            portas.append((numero, servico.strip()))
    return portas


def next_steps(sensiveis):
    """Linhas de próximos passos; destaca portas sensíveis quando houver."""
    passos = ['PRÓXIMOS PASSOS',
              '- Confirme se cada serviço aberto precisa mesmo estar acessível desta origem.']
    if sensiveis:
        passos.append('- Atenção: serviços de administração/banco expostos ('
                      + ', '.join(sensiveis) + '); restrinja por firewall/VPN a clientes autorizados.')
    passos += ['- Para serviços web, revise autenticação e cabeçalhos; para serviços de login, revise senha e TLS.',
               '- Valide manualmente antes de concluir: inventário de portas não é prova de falha nem de segurança.']
    return passos
