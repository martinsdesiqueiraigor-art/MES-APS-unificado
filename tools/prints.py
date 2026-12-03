"""Gera prints das telas no tamanho de celular (390x844), nos temas claro e escuro.

Uso: python tools/prints.py [rota ...]
Sobe o MES com dados de demonstração numa pasta temporária, entra como admin e grava PNGs em prints/.
Requer: pip install playwright && playwright install chromium
"""
import os, subprocess, sys, tempfile, time, urllib.request
from playwright.sync_api import sync_playwright

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORTA = os.environ.get("PRINTS_PORTA", "3901")
BASE = f"http://127.0.0.1:{PORTA}"
ROTAS = sys.argv[1:] or ["/operador", "/supervisor"]
SAIDA = os.path.join(RAIZ, "prints")


def subir():
    dados = tempfile.mkdtemp()
    env = dict(os.environ, MES_DATA_DIR=dados, MES_ADMIN_PASSWORD="Prints@2026", MES_DEMO_DATA="true", PORT=PORTA)
    proc = subprocess.Popen([sys.executable, os.path.join(RAIZ, "mes_aps.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            urllib.request.urlopen(BASE + "/login"); return proc
        except Exception:
            time.sleep(0.25)
    proc.kill(); raise SystemExit("o MES não subiu")


def nome(rota):
    return rota.strip("/").replace("/", "_") or "inicio"


def main():
    os.makedirs(SAIDA, exist_ok=True)
    proc = subir()
    try:
        with sync_playwright() as p:
            br = p.chromium.launch()
            pg = br.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=2)
            pg.goto(BASE + "/login")
            pg.screenshot(path=f"{SAIDA}/login-claro.png")
            pg.fill("input[name=matricula]", "admin"); pg.fill("input[name=senha]", "Prints@2026")
            pg.click("button[type=submit]"); pg.wait_for_load_state()
            if "trocar" in pg.url:
                pg.fill("input[name=atual]", "Prints@2026"); pg.fill("input[name=nova]", "Prints@2027x")
                pg.fill("input[name=nova2]", "Prints@2027x"); pg.click("text=Salvar nova senha"); pg.wait_for_load_state()
            for tema in ("claro", "escuro"):
                pg.evaluate(f"localStorage.setItem('mes-tema', '{tema}')")
                for rota in ROTAS:
                    pg.goto(BASE + rota); pg.wait_for_timeout(500)
                    largura = pg.evaluate("document.documentElement.scrollWidth")
                    if largura > 390:
                        print(f"AVISO: {rota} ({tema}) rola na horizontal: {largura}px")
                    pg.screenshot(path=f"{SAIDA}/{nome(rota)}-{tema}.png")
                pg.click("#btnMenu"); pg.wait_for_timeout(350)
                pg.screenshot(path=f"{SAIDA}/menu-aberto-{tema}.png")
            br.close()
    finally:
        proc.kill()
    print("prints em", SAIDA)


if __name__ == "__main__":
    main()
