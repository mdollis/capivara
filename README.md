# Capivara — limpeza e segurança para macOS

App nativo (SwiftUI, macOS 14+) que procura lixo, resíduos de instalação, apps sem uso,
arquivos duplicados e sinais de malware, espionagem ou consumo indevido de recursos.

## Instalar

Requer macOS 14 (Sonoma) ou mais novo. Funciona em Macs Apple Silicon e Intel.

**Pelo Terminal (recomendado)**: baixa a última versão, instala em `/Applications` e abre:

```bash
curl -fsSL https://raw.githubusercontent.com/mdollis/capivara/main/install.sh | bash
```

O mesmo comando atualiza para a versão mais nova.

**Manualmente**:

1. Baixe `Capivara.zip` na página de [Releases](https://github.com/mdollis/capivara/releases/latest).
2. Descompacte e arraste `Capivara.app` para a pasta Aplicativos.
3. Como o app não é notarizado pela Apple, o macOS bloqueia a primeira abertura. Libere de um destes jeitos:
   - Ajustes do Sistema › Privacidade e Segurança › **Abrir Mesmo Assim**; ou
   - no Terminal: `xattr -dr com.apple.quarantine /Applications/Capivara.app`

Depois, conceda **Acesso Total ao Disco** ao Capivara (Ajustes do Sistema › Privacidade e Segurança)
para a análise completa.

## Compilar a partir do código

Precisa das Command Line Tools da Apple (`xcode-select --install`).

```bash
./build.sh            # gera build/Capivara.app (universal)
open build/Capivara.app
```

Para publicar uma nova versão no GitHub: `./release.sh 1.1`.

## Módulos

| Módulo | O que procura |
|---|---|
| Lixo do sistema | Caches, logs, DerivedData/npm/Gradle/Cargo/Go, instaladores (.dmg/.pkg) em Downloads, backups e firmwares de iPhone, Lixeira |
| Resíduos de instalação | Application Support, Containers, Preferências, estados salvos, cookies de apps desinstalados; LaunchAgents/Daemons apontando para programas que não existem; helpers privilegiados órfãos |
| Apps sem uso | Apps não abertos há N dias (Spotlight), com desinstalação completa (app + arquivos relacionados) |
| Arquivos duplicados | Conteúdo idêntico por SHA-256 (pré-filtro por tamanho e hash dos primeiros 64 KB) |
| Segurança e privacidade | SIP, Gatekeeper, FileVault, firewall, XProtect; itens de inicialização (assinatura, scripts que baixam código, disfarce de nome da Apple, pastas ocultas/temporárias); permissões de gravação de tela, teclado, acessibilidade, câmera e microfone; extensões de navegador com acesso a todos os sites; proxy, DNS, /etc/hosts, SSH/VNC abertos; certificados raiz e perfis/MDM; extensões de sistema e kernel; executáveis em locais suspeitos; apps com assinatura inválida; nomes de adware, stalkerware e acesso remoto conhecidos |
| Processos e rede | Maior uso de CPU/memória, conexões ativas por processo, binários sem assinatura, apagados do disco, rodando de /tmp ou pastas ocultas, mineradores de criptomoeda |

## Segurança do próprio app

- A análise não altera nada.
- Remoções vão para a **Lixeira** (reversível); só “Esvaziar a Lixeira” é definitivo.
- Toda ação mostra a lista exata de itens e caminhos antes de confirmar e, ao final, o que deu certo e o que falhou (com opção de tentar de novo como administrador).
- Caminhos do sistema (`/System`, `/usr`, a própria pasta `Library` etc.) são bloqueados.
- Itens do sistema pedem senha de administrador pela janela do próprio macOS.

Para uma análise completa, conceda **Acesso Total ao Disco** ao Capivara
(Ajustes do Sistema › Privacidade e Segurança). Como o app é assinado ad-hoc,
cada nova versão instalada pode exigir conceder de novo.

## Linha de comando

```bash
/Applications/Capivara.app/Contents/MacOS/Capivara --scan security   # junk|leftovers|unusedApps|duplicates|security|processes
```

## Limitações

A detecção de malware é heurística e complementa (não substitui) o XProtect.
As conexões de rede só aparecem para processos do seu usuário.

## Créditos

Criado pela [Avni](https://avni.com.br).
