# Capivara — limpeza e segurança para macOS e Windows

App nativo que procura lixo, resíduos de instalação, programas sem uso,
arquivos duplicados e sinais de malware, espionagem ou consumo indevido de recursos.

- **macOS**: SwiftUI, macOS 14+ (Apple Silicon e Intel).
- **Windows**: WPF/.NET 10, Windows 10 e 11 (64 bits; também roda em PCs ARM pela emulação do Windows).

## Baixar

| | |
|---|---|
| **Windows 10/11** | [⬇️ Baixar Capivara-Setup.exe](https://github.com/mdollis/capivara/releases/latest/download/Capivara-Setup.exe) — abra o arquivo baixado e clique em Avançar até o fim |
| **Mac** | [⬇️ Baixar Capivara.zip](https://github.com/mdollis/capivara/releases/latest/download/Capivara.zip) — veja os passos em “Instalar no Mac” |

> No Windows, se aparecer “O Windows protegeu o computador”, clique em **Mais informações** e depois em **Executar assim mesmo**.
> Isso acontece com programas sem certificado pago de assinatura e é esperado.

## Instalar no Windows

**Pelo PowerShell** (alternativa ao link acima): baixa a última versão, instala para o seu usuário e abre:

```powershell
irm https://raw.githubusercontent.com/mdollis/capivara/main/windows/install.ps1 | iex
```

O mesmo comando atualiza para a versão mais nova.

**Manualmente**: baixe `Capivara-Setup.exe` na página de [Releases](https://github.com/mdollis/capivara/releases/latest)
e execute. Como o instalador não tem assinatura digital paga, o Windows pode mostrar
“O Windows protegeu o computador”: clique em **Mais informações › Executar assim mesmo**.
Não precisa de senha de administrador. Também há o `Capivara-Windows-x64.zip`, com o programa
sem instalador.

Para a análise completa, use **Reabrir como administrador** na visão geral do app.

## Instalar no Mac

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

**Windows** (precisa do [.NET 10 SDK](https://dotnet.microsoft.com/download)):

```powershell
dotnet publish windows/Capivara/Capivara.csproj -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o out
out\Capivara.exe
```

Cada push em `windows/` compila e testa no Windows pelo GitHub Actions (análises, ações reais e
imagens das telas, em *Artifacts*). Quando sai uma release, o instalador do Windows é anexado a ela.

**Mac** (precisa das Command Line Tools da Apple, `xcode-select --install`):

```bash
./build.sh            # gera build/Capivara.app (universal)
open build/Capivara.app
```

Para publicar uma nova versão (Mac e Windows) no GitHub: `./release.sh 1.1`.

## Módulos no Windows

| Módulo | O que procura |
|---|---|
| Lixo do sistema | Temporários do usuário e do Windows, caches de navegadores (Chrome, Edge, Brave, Firefox…) e de apps, caches de shaders, relatórios de falhas e despejos de memória, atualizações já baixadas, caches de desenvolvimento (npm, pip, NuGet, Gradle, Cargo, Go), instaladores esquecidos em Downloads, Lixeira |
| Resíduos de instalação | Pastas em AppData e ProgramData de programas desinstalados, dados de apps da Microsoft Store removidos, atalhos quebrados, itens de inicialização apontando para programas que não existem, entradas de desinstalação órfãs |
| Programas sem uso | Programas não abertos há N dias (histórico do próprio Windows: UserAssist, BAM e Prefetch), removidos pelo desinstalador do próprio programa |
| Arquivos duplicados | Conteúdo idêntico por SHA-256; ignora links físicos e arquivos que só estão no OneDrive |
| Segurança e privacidade | Microsoft Defender (tempo real, definições, exclusões, ameaças detectadas), firewall, UAC, SmartScreen, Secure Boot, BitLocker, Área de Trabalho Remota; itens de inicialização (registro, pasta Inicializar, tarefas agendadas, serviços) com assinatura, comandos que baixam/escondem código e disfarce de nomes do Windows; apps que usaram câmera, microfone e localização; extensões de navegador; proxy, DNS e arquivo hosts; certificados raiz e MDM; executáveis soltos em pastas suspeitas; programas com assinatura inválida; nomes de adware, stalkerware e acesso remoto |
| Processos e rede | Maior uso de CPU/memória, conexões ativas por processo, executáveis sem assinatura, apagados do disco, rodando de pastas temporárias, disfarçados de componentes do Windows, mineradores |

## Módulos no Mac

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
- Remoções vão para a **Lixeira** (reversível); só “Esvaziar a Lixeira” é definitivo. No Windows, pastas de cache e temporários têm o conteúdo apagado (os programas recriam), e o que estiver em uso fica.
- Toda ação mostra a lista exata de itens e caminhos antes de confirmar e, ao final, o que deu certo e o que falhou (com opção de tentar de novo como administrador).
- Caminhos do sistema são bloqueados (no Mac, `/System`, `/usr`, a própria pasta `Library` etc.; no Windows, `C:\Windows`, `Arquivos de Programas`, as pastas do usuário etc.).
- Itens do sistema pedem permissão de administrador pela janela do próprio sistema.
- No Windows, antes de remover algo do registro, o Capivara salva um `.reg` em `%LOCALAPPDATA%\Capivara\Backups` (dá para restaurar com duplo clique).

No Mac, para uma análise completa, conceda **Acesso Total ao Disco** ao Capivara
(Ajustes do Sistema › Privacidade e Segurança). Como o app é assinado ad-hoc,
cada nova versão instalada pode exigir conceder de novo.

## Linha de comando

```bash
/Applications/Capivara.app/Contents/MacOS/Capivara --scan security   # junk|leftovers|unusedApps|duplicates|security|processes
```

```powershell
& "$env:LOCALAPPDATA\Programs\Capivara\Capivara.exe" --scan security --out resultado.txt
```

## Limitações

A detecção de malware é heurística e complementa (não substitui) o XProtect, no Mac, e o Microsoft Defender, no Windows.
No Mac, as conexões de rede só aparecem para processos do seu usuário. No Windows, sem permissão de administrador
alguns detalhes de serviços do sistema ficam ocultos.

## Créditos

Criado pela [Avni](https://avni.com.br).
