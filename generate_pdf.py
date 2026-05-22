from datetime import date
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas


PROJECT_DIR = Path(__file__).resolve().parent
OUTPUT_PATH = PROJECT_DIR / "Colorless_Ports_PoC_Relatorio_Tecnico.pdf"
TODAY = date.today().strftime("%d/%m/%Y")

PAGE_W, PAGE_H = A4
LEFT = 50
RIGHT = PAGE_W - 50
TOP = PAGE_H - 50
BOTTOM = 45
CONTENT_W = RIGHT - LEFT

PRIMARY = colors.HexColor("#15376D")
SECONDARY = colors.HexColor("#0F6CBD")
ACCENT = colors.HexColor("#14B8D4")
TEXT = colors.HexColor("#1F2937")
MUTED = colors.HexColor("#667085")
SURFACE = colors.HexColor("#F5F7FB")
LINE = colors.HexColor("#D7DFEA")
CODE_BG = colors.HexColor("#1D2635")
CODE_TEXT = colors.HexColor("#DDF4FF")
SUCCESS_BG = colors.HexColor("#EAF7EE")
SUCCESS_LINE = colors.HexColor("#91C7A3")


class ReportBuilder:
    def __init__(self, output_path):
        self.c = canvas.Canvas(str(output_path), pagesize=A4)
        self.page = 0
        self.y = TOP

    def save(self):
        self.c.save()

    def new_page(self):
        if self.page > 0:
            self.c.showPage()
        self.page += 1
        self.y = TOP
        if self.page > 1:
            self.draw_header_footer()

    def draw_header_footer(self):
        self.c.setFillColor(PRIMARY)
        self.c.rect(0, PAGE_H - 18, PAGE_W, 18, stroke=0, fill=1)
        self.c.setFillColor(colors.white)
        self.c.setFont("Helvetica-Bold", 8)
        self.c.drawString(LEFT, PAGE_H - 12, "Colorless Ports PoC")
        self.c.setFont("Helvetica", 8)
        self.c.drawRightString(RIGHT, PAGE_H - 12, f"Pagina {self.page}")
        self.c.setFillColor(MUTED)
        self.c.setFont("Helvetica-Oblique", 7)
        self.c.drawCentredString(PAGE_W / 2, 16, f"Documento gerado em {TODAY}")

    def ensure_space(self, needed):
        if self.y - needed < BOTTOM:
            self.new_page()

    def cover(self):
        self.new_page()
        self.c.setFillColor(PRIMARY)
        self.c.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
        self.c.setFillColor(ACCENT)
        self.c.rect(0, PAGE_H - 235, PAGE_W, 6, stroke=0, fill=1)

        self.c.setFillColor(colors.white)
        self.c.setFont("Helvetica-Bold", 30)
        self.c.drawCentredString(PAGE_W / 2, PAGE_H - 160, "Colorless Ports")
        self.c.setFont("Helvetica", 16)
        self.c.drawCentredString(PAGE_W / 2, PAGE_H - 188, "Relatorio Tecnico Profissional")
        self.c.setFont("Helvetica-Oblique", 11)
        self.c.drawCentredString(PAGE_W / 2, PAGE_H - 210, "Estrutura, pipeline P4 e funcionamento do projeto")

        box_x = 58
        box_y = 210
        box_w = PAGE_W - 116
        box_h = 170
        self.c.setFillColor(colors.white)
        self.c.roundRect(box_x, box_y, box_w, box_h, 12, stroke=0, fill=1)

        meta = [
            ("Data", TODAY),
            ("Tecnologias", "P4_16, BMv2, Mininet, Docker, Python"),
            ("Arquitetura", "v1model com classificacao dinamica por MAC"),
            ("Escopo", "PoC para atribuicao de VLAN sem porta fixa"),
        ]
        y = box_y + box_h - 35
        for label, value in meta:
            self.c.setFillColor(MUTED)
            self.c.setFont("Helvetica-Bold", 10)
            self.c.drawString(box_x + 18, y, label.upper())
            self.c.setFillColor(TEXT)
            self.c.setFont("Helvetica", 10)
            self.c.drawString(box_x + 130, y, value)
            y -= 30

        self.c.setFillColor(colors.HexColor("#D9E8FF"))
        self.c.setFont("Helvetica", 9)
        self.c.drawCentredString(PAGE_W / 2, 68, "Documento produzido a partir da analise dos arquivos reais do repositorio")

    def section(self, title):
        self.ensure_space(30)
        self.c.setFillColor(PRIMARY)
        self.c.roundRect(LEFT, self.y - 20, CONTENT_W, 20, 6, stroke=0, fill=1)
        self.c.setFillColor(colors.white)
        self.c.setFont("Helvetica-Bold", 13)
        self.c.drawString(LEFT + 12, self.y - 14, title)
        self.y -= 30

    def subsection(self, title):
        self.ensure_space(20)
        self.c.setFillColor(SECONDARY)
        self.c.setFont("Helvetica-Bold", 10.5)
        self.c.drawString(LEFT, self.y, title)
        self.y -= 16

    def paragraph(self, text, font="Helvetica", size=9.4, color=TEXT, leading=14):
        lines = simpleSplit(text, font, size, CONTENT_W)
        needed = len(lines) * leading + 4
        self.ensure_space(needed)
        self.c.setFillColor(color)
        self.c.setFont(font, size)
        for line in lines:
            self.c.drawString(LEFT, self.y, line)
            self.y -= leading
        self.y -= 4

    def bullet(self, text):
        bullet_width = CONTENT_W - 18
        lines = simpleSplit(text, "Helvetica", 9.2, bullet_width)
        needed = len(lines) * 13 + 3
        self.ensure_space(needed)
        self.c.setFillColor(TEXT)
        self.c.setFont("Helvetica-Bold", 10)
        self.c.drawString(LEFT + 4, self.y, u"•")
        self.c.setFont("Helvetica", 9.2)
        x = LEFT + 18
        for line in lines:
            self.c.drawString(x, self.y, line)
            self.y -= 13
        self.y -= 2

    def code(self, text):
        lines = text.split("\n")
        leading = 11
        height = len(lines) * leading + 16
        self.ensure_space(height)
        self.c.setFillColor(CODE_BG)
        self.c.roundRect(LEFT, self.y - height + 6, CONTENT_W, height, 6, stroke=0, fill=1)
        self.c.setFillColor(CODE_TEXT)
        self.c.setFont("Courier", 8.5)
        line_y = self.y - 8
        for line in lines:
            self.c.drawString(LEFT + 10, line_y, line)
            line_y -= leading
        self.y -= height + 6

    def key_value_table(self, title, rows):
        row_h = 22
        title_h = 22
        height = title_h + len(rows) * row_h
        self.ensure_space(height + 6)

        self.c.setFillColor(SECONDARY)
        self.c.rect(LEFT, self.y - title_h, CONTENT_W, title_h, stroke=0, fill=1)
        self.c.setFillColor(colors.white)
        self.c.setFont("Helvetica-Bold", 10)
        self.c.drawString(LEFT + 10, self.y - 15, title)

        table_top = self.y - title_h
        key_w = 150
        val_w = CONTENT_W - key_w
        for index, (key, value) in enumerate(rows):
            y1 = table_top - ((index + 1) * row_h)
            fill = SURFACE if index % 2 == 0 else colors.white
            self.c.setFillColor(fill)
            self.c.rect(LEFT, y1, CONTENT_W, row_h, stroke=0, fill=1)
            self.c.setStrokeColor(LINE)
            self.c.rect(LEFT, y1, CONTENT_W, row_h, stroke=1, fill=0)
            self.c.line(LEFT + key_w, y1, LEFT + key_w, y1 + row_h)
            self.c.setFillColor(TEXT)
            self.c.setFont("Helvetica-Bold", 8.7)
            self.c.drawString(LEFT + 8, y1 + 8, key)
            self.c.setFont("Helvetica", 8.7)
            self.c.drawString(LEFT + key_w + 8, y1 + 8, value)

        self.y = table_top - len(rows) * row_h - 12

    def matrix_table(self, title, headers, rows, col_widths):
        title_h = 22
        row_h = 22
        height = title_h + row_h + len(rows) * row_h
        self.ensure_space(height + 8)

        self.c.setFillColor(SECONDARY)
        self.c.rect(LEFT, self.y - title_h, CONTENT_W, title_h, stroke=0, fill=1)
        self.c.setFillColor(colors.white)
        self.c.setFont("Helvetica-Bold", 10)
        self.c.drawString(LEFT + 10, self.y - 15, title)

        y = self.y - title_h - row_h
        x = LEFT
        self.c.setFillColor(PRIMARY)
        self.c.rect(LEFT, y, CONTENT_W, row_h, stroke=0, fill=1)
        self.c.setFillColor(colors.white)
        self.c.setFont("Helvetica-Bold", 8.2)
        for header, width in zip(headers, col_widths):
            self.c.drawCentredString(x + width / 2, y + 8, header)
            x += width

        for row_index, row in enumerate(rows):
            y -= row_h
            fill = SURFACE if row_index % 2 == 0 else colors.white
            self.c.setFillColor(fill)
            self.c.rect(LEFT, y, CONTENT_W, row_h, stroke=0, fill=1)
            self.c.setStrokeColor(LINE)
            self.c.rect(LEFT, y, CONTENT_W, row_h, stroke=1, fill=0)
            x = LEFT
            self.c.setFillColor(TEXT)
            self.c.setFont("Helvetica", 8.2)
            for value, width in zip(row, col_widths):
                self.c.line(x, y, x, y + row_h)
                self.c.drawCentredString(x + width / 2, y + 8, str(value))
                x += width
            self.c.line(x, y, x, y + row_h)

        self.y = y - 14

    def conclusion(self, text):
        self.ensure_space(26)
        self.c.setFillColor(SUCCESS_BG)
        self.c.setStrokeColor(SUCCESS_LINE)
        self.c.roundRect(LEFT, self.y - 20, CONTENT_W, 20, 5, stroke=1, fill=1)
        self.c.setFillColor(TEXT)
        self.c.setFont("Helvetica-Bold", 9)
        self.c.drawString(LEFT + 10, self.y - 13, text)
        self.y -= 28


def generate():
    report = ReportBuilder(OUTPUT_PATH)
    report.cover()

    report.new_page()
    report.section("Sumario Executivo")
    report.paragraph(
        "Este relatorio apresenta uma visao tecnica e organizada do projeto Colorless Ports PoC. "
        "A solucao demonstra como um switch programavel em P4_16 pode classificar trafego pela identidade "
        "do host de origem, inserir dinamicamente uma VLAN e aplicar isolamento L2 sem configuracao estatica por porta."
    )
    report.key_value_table("Visao Geral", [
        ("Objetivo", "Validar o conceito de colorless ports com VLAN atribuida por MAC de origem."),
        ("Dataplane", "Programa P4_16 em colorless.p4 compilado para BMv2/v1model."),
        ("Controle", "Rules.txt aplicado no switch via simple_switch_CLI e topo.py."),
        ("Topologia", "Um switch BMv2 e tres hosts conectados as portas 1, 2 e 3."),
        ("Execucao", "Docker Compose, Mininet e Python para automacao do laboratorio."),
    ])

    report.section("1. Estrutura do Projeto")
    report.paragraph(
        "O repositorio concentra os artefatos necessarios para compilar o pipeline P4, subir o ambiente em container, "
        "instanciar a topologia Mininet e programar o switch BMv2. A organizacao e enxuta, mas cobre todas as etapas do fluxo operacional."
    )
    report.key_value_table("Arquivos Principais", [
        ("colorless.p4", "Implementa parser, ingress, egress e deparser do switch programavel."),
        ("topo.py", "Cria a topologia, sobe o BMv2, aplica regras e configura multicast."),
        ("rules.txt", "Define a classificacao por MAC e o encaminhamento por VLAN e destino."),
        ("colorless.json", "Artefato compilado consumido pelo BMv2 no inicio do switch."),
        ("docker-compose.yml", "Define o container privilegiado com a imagem behavioral-model."),
        ("README.md", "Documenta compilacao, execucao, testes e comandos de depuracao."),
    ])

    report.section("2. Arquitetura Funcional")
    report.paragraph(
        "A arquitetura do projeto esta dividida em tres partes. O plano de dados toma decisoes em tempo de pacote. "
        "O plano de controle carrega as entradas de tabela. A infraestrutura de laboratorio fornece reproducao e observabilidade."
    )
    report.bullet("Plano de dados em P4_16: responsavel por parsing, classificacao, tagging e forwarding.")
    report.bullet("Plano de controle via CLI Thrift: popula as tabelas match-action do BMv2.")
    report.bullet("Laboratorio com Docker e Mininet: cria hosts, links e switch de forma reproduzivel.")
    report.code(
        "Fluxo operacional\n"
        "1. Compilar colorless.p4 para colorless.json\n"
        "2. Subir o container com docker compose up -d\n"
        "3. Entrar no container e executar python topo.py\n"
        "4. Iniciar o BMv2 com o JSON compilado\n"
        "5. Aplicar rules.txt com simple_switch_CLI\n"
        "6. Configurar grupos multicast para flood por VLAN"
    )

    report.new_page()
    report.section("3. Funcionamento do Pipeline P4")
    report.subsection("3.1 Parser")
    report.paragraph(
        "O parser extrai obrigatoriamente o cabecalho Ethernet. Quando encontra EtherType 0x8100, o programa extrai a tag VLAN 802.1Q. "
        "Quando encontra EtherType 0x0800, extrai diretamente o cabecalho IPv4. Outros protocolos sao aceitos sem parsing adicional."
    )
    report.subsection("3.2 Ingress")
    report.paragraph(
        "O ingress contem a logica principal do PoC. A tabela colorless_classification usa o MAC de origem para decidir a VLAN do pacote. "
        "A acao set_vlan torna o header VLAN valido, define o VID e ajusta o EtherType Ethernet para 0x8100. Depois disso, a tabela mac_forwarding "
        "usa VID e MAC de destino para decidir a porta de saida ou o flood dentro da VLAN."
    )
    report.matrix_table(
        "Tabelas Match-Action",
        ["Tabela", "Chave", "Acoes", "Padrao"],
        [
            ["colorless_classification", "MAC origem", "set_vlan | drop", "drop"],
            ["mac_forwarding", "VID + MAC destino", "forward | flood | drop", "flood"],
        ],
        [165, 110, 120, 97],
    )
    report.subsection("3.3 Egress e Deparser")
    report.paragraph(
        "Nao ha processamento relevante no egress para este PoC. O deparser remonta o pacote na ordem Ethernet, VLAN e IPv4. "
        "Isso garante que a tag inserida no ingress seja efetivamente emitida na saida quando a classificacao e bem-sucedida."
    )
    report.code(
        "Acoes principais\n"
        "set_vlan(vid): cria tag 802.1Q e ajusta o EtherType para 0x8100\n"
        "forward(port): grava standard_metadata.egress_spec\n"
        "flood(): usa grupo multicast calculado como VID + 100"
    )

    report.section("4. Topologia de Rede")
    report.paragraph(
        "A topologia definida em topo.py contem um switch BMv2 chamado s1 e tres hosts com MACs e IPs deterministas. "
        "Os enlaces sao fixos e conectam cada host a uma porta dedicada do switch."
    )
    report.matrix_table(
        "Mapa da Topologia",
        ["Host", "IP", "MAC", "Porta", "VLAN"],
        [
            ["h1", "10.0.0.1/24", "00:00:00:00:00:01", "1", "10"],
            ["h2", "10.0.0.2/24", "00:00:00:00:00:02", "2", "20"],
            ["h3", "10.0.0.3/24", "00:00:00:00:00:03", "3", "10"],
        ],
        [55, 100, 180, 65, 92],
    )
    report.paragraph(
        "Nos hosts, a classe P4Host desabilita offloads e IPv6 para evitar interferencia na emulacao. No switch, a classe P4Switch aguarda interfaces, "
        "aciona o simple_switch, valida a disponibilidade da porta Thrift e so entao permite a carga das regras."
    )

    report.new_page()
    report.section("5. Plano de Controle e Regras")
    report.paragraph(
        "O arquivo rules.txt popula as duas tabelas do pipeline. Primeiro, associa o MAC de origem a uma VLAN. Em seguida, associa a combinacao de VLAN e MAC de destino a uma porta fisica."
    )
    report.subsection("5.1 Classificacao Colorless")
    report.code(
        "table_add colorless_classification set_vlan 00:00:00:00:00:01 => 10\n"
        "table_add colorless_classification set_vlan 00:00:00:00:00:02 => 20\n"
        "table_add colorless_classification set_vlan 00:00:00:00:00:03 => 10"
    )
    report.subsection("5.2 Encaminhamento L2 por VLAN")
    report.code(
        "table_add mac_forwarding forward 10 00:00:00:00:00:01 => 1\n"
        "table_add mac_forwarding forward 20 00:00:00:00:00:02 => 2\n"
        "table_add mac_forwarding forward 10 00:00:00:00:00:03 => 3"
    )
    report.paragraph(
        "O topo.py remove comentarios e linhas vazias antes da carga no CLI. Depois, cria grupos multicast 110 e 120 para restringir flood a cada dominio VLAN. "
        "Com isso, MACs desconhecidos ainda podem ser disseminados, mas apenas dentro do VID correto."
    )

    report.section("6. Processo de Execucao")
    report.code(
        "docker run --rm -v $(pwd):/workdir -w /workdir --platform linux/amd64 \\\n"
        "  p4lang/p4c:latest p4c --target bmv2 --arch v1model colorless.p4 -o colorless.json\n\n"
        "docker compose up -d\n"
        "docker exec -it p4-colorless-poc bash\n"
        "python topo.py"
    )
    report.bullet("Se o JSON compilado existir, topo.py reutiliza o artefato e pula a compilacao.")
    report.bullet("O compose atual usa p4lang/behavioral-model:latest em modo privilegiado.")
    report.bullet("O Dockerfile e um artefato alternativo, nao a base principal do fluxo atual.")

    report.section("7. Validacao Funcional")
    report.matrix_table(
        "Cenarios de Teste",
        ["Teste", "Comando", "Resultado esperado"],
        [
            ["Intra-VLAN", "h1 ping -c 3 h3", "Sucesso"],
            ["Inter-VLAN", "h1 ping -c 3 h2", "Falha"],
            ["Inspecao", "simple_switch_CLI --thrift-port 9090", "Tabelas e multicast visiveis"],
        ],
        [100, 210, 182],
    )

    report.new_page()
    report.section("8. Conclusao")
    report.paragraph(
        "O projeto valida com clareza o conceito de colorless ports. A classificacao dinamica por MAC de origem elimina a dependencia de VLAN fixa por porta, "
        "enquanto o forwarding baseado em VID e MAC de destino preserva isolamento entre dominios L2."
    )
    report.conclusion("Pipeline P4 funcional com insercao dinamica de VLAN")
    report.conclusion("Isolamento entre VLANs garantido por tabelas match-action")
    report.conclusion("Automacao operacional com Mininet, BMv2, Docker e Python")
    report.conclusion("Base adequada para evolucao futura com SDN ou hardware programavel")

    report.save()
    print(f"PDF gerado com sucesso: {OUTPUT_PATH}")


if __name__ == "__main__":
    generate()
