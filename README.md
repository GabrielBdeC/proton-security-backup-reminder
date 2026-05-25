# Proton Security Backup Reminder

App desktop pequeno, escrito em Go, para lembrar e gerar backup criptografado mensal dos exports do Proton Pass e Proton Authenticator.

Esta versão não usa interface web e não exige `age` instalado. Ela grava arquivos compatíveis com o formato `age` usando implementação embutida no app. No Linux, a implementação criptográfica usa OpenSSL via cgo para ChaCha20-Poly1305.

## Requisitos Linux

```bash
sudo apt install golang gcc pkg-config libssl-dev tk
```

O `tk` é usado apenas para a interface gráfica nativa via `wish`. O binário `age` não é necessário.

## Compilar

```bash
go test ./...
go build -trimpath -ldflags="-s -w" -o proton-security-backup-reminder .
```

## Rodar

```bash
./proton-security-backup-reminder
```

## Uso

1. Clique em `Configurar criptografia`.
2. Guarde fisicamente o arquivo `age-identity.txt`.
3. Exporte seus dados do Proton Authenticator e Proton Pass.
4. Selecione os dois exports no app.
5. Clique em `Gerar backup criptografado`.
6. Salve o `.zip.age` no seu drive sincronizado.

O app também grava:

- `.sha256`, hash do arquivo criptografado.
- `.plainzip.sha256`, hash do ZIP antes da criptografia.

## Scheduler mensal

O botão `Criar scheduler mensal` instala o app em `~/.local/bin` e cria um timer `systemd --user` para abrir no dia 1 de cada mês às 04:00 se o backup do mês ainda não existir.

O scheduler não gera backup automaticamente. Ele apenas abre o aplicativo como lembrete mensal. O backup continua exigindo que você selecione os exports e clique em `Gerar backup criptografado`.

Quando o scheduler já existe, o app mostra o botão `Remover scheduler mensal`. Esse botão remove apenas o agendamento automático e mantém a cópia instalada do aplicativo.

Para rodar mesmo sem login gráfico ativo:

```bash
loginctl enable-linger "$USER"
```

## Restaurar manualmente com age

Como o arquivo é compatível com o formato age, você pode descriptografar com o `age` oficial:

```bash
age -d -i age-identity.txt proton-security-backup-YYYY-MM-HOST.zip.age > restore.zip
unzip restore.zip
```
