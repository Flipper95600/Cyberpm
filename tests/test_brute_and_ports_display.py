"""Veredito do Hydra e contexto de portas na revisão."""
import tempfile
import unittest
from pathlib import Path

from hydra_window import summarize_result
from port_summary import summarize
from service_context import service_note, open_ports, next_steps


class HydraVeredito(unittest.TestCase):
    def test_senha_encontrada(self):
        linhas = ['[22][ssh] host: 127.0.0.1   login: aluno   password: rede2026\n',
                  '1 of 1 target successfully completed, 1 valid password found\n']
        titulo, detalhe = summarize_result(linhas, 0, False)
        self.assertEqual(titulo, 'SENHA ENCONTRADA')
        texto = '\n'.join(detalhe)
        self.assertIn('aluno', texto); self.assertIn('rede2026', texto)
        self.assertIn('Troque a senha', texto)

    def test_login_nao_confunde_campo_misc(self):
        # A linha real do http-post-form traz um campo misc: com "/login:...".
        linha = ('[33265][http-post-form] host: 127.0.0.1   '
                 'misc: /login:user=^USER^&pass=^PASS^:F=LOGIN_INVALIDO   '
                 'login: aluno   password: rede2026\n')
        titulo, detalhe = summarize_result([linha], 0, False)
        self.assertEqual(titulo, 'SENHA ENCONTRADA')
        texto = '\n'.join(detalhe)
        self.assertIn('usuário: aluno  senha: rede2026', texto)
        self.assertNotIn('^USER^', texto)

    def test_nenhuma_senha(self):
        titulo, detalhe = summarize_result(['0 valid passwords found\n'], 0, False)
        self.assertEqual(titulo, 'NENHUMA SENHA DA LISTA FUNCIONOU')
        self.assertIn('não prova', '\n'.join(detalhe))

    def test_bloqueio_ou_erro(self):
        linhas = ['[ERROR] could not connect to ssh://host:22 - Connection refused\n']
        titulo, detalhe = summarize_result(linhas, 255, False)
        self.assertIn('NÃO CONCLUÍDO', titulo)
        self.assertIn('Reduza as conexões', '\n'.join(detalhe))

    def test_interrompido(self):
        titulo, _ = summarize_result(['[22][ssh] algo\n'], 255, True)
        self.assertEqual(titulo, 'INTERROMPIDO')

    def test_encerrado_desconhecido(self):
        titulo, _ = summarize_result(['linha qualquer\n'], 3, False)
        self.assertIn('ENCERRADO (código 3)', titulo)


class PortasContexto(unittest.TestCase):
    def xml(self, *portas):
        corpo = ''.join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                        f'<service name="{n}"/></port>' for p, n in portas)
        return (f'<nmaprun><host><ports>{corpo}</ports></host>'
                '<runstats><finished exit="success"/></runstats></nmaprun>')

    def escrever(self, texto):
        d = tempfile.mkdtemp(dir=Path(__file__).parent)
        caminho = Path(d) / 'scan.xml'
        caminho.write_text(texto)
        self.addCleanup(lambda: (caminho.unlink(missing_ok=True), Path(d).rmdir()))
        return caminho

    def test_porta_sensivel_marca_atencao_e_proximos_passos(self):
        resultado = summarize(self.escrever(self.xml((3306, 'mysql'), (80, 'http'))), 'exemplo.invalid')
        self.assertIn('PORTAS ABERTAS: 2', resultado)
        self.assertIn('ATENÇÃO — 3306/tcp', resultado)
        self.assertIn('MySQL', resultado)
        self.assertIn('PRÓXIMOS PASSOS', resultado)
        self.assertIn('serviços de administração/banco expostos', resultado)
        # Não afirma vulnerabilidade confirmada
        self.assertIn('nenhuma vulnerabilidade confirmada', resultado)

    def test_porta_comum_sem_atencao(self):
        resultado = summarize(self.escrever(self.xml((443, 'https'))), 'exemplo.invalid')
        self.assertIn('INFORMATIVO — 443/tcp', resultado)
        self.assertNotIn('serviços de administração/banco expostos', resultado)

    def test_helpers(self):
        self.assertTrue(service_note(3389)[1])          # RDP é sensível
        self.assertIsNone(service_note(12345))
        self.assertEqual(open_ports('22/tcp open ssh\n80/tcp open http\n9/udp open x'),
                         [(22, 'ssh'), (80, 'http')])
        self.assertIn('PRÓXIMOS PASSOS', next_steps(['3306 MySQL'])[0])


if __name__ == '__main__':
    unittest.main(verbosity=2)
