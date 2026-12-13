# crypt

Programma per Windows che cifra file e cartelle con una password scelta da te.
AES-256-GCM a blocchi, chiave derivata con PBKDF2-HMAC-SHA256.

## File

| File | Cosa fa |
|------|---------|
| `crittografa.exe` | cifra e decifra file e cartelle |
| `decrypt.exe` | stessa cosa, ma pensato per decifrare (doppio clic) |
| `main.go` | codice sorgente |
| `go.mod` | modulo Go |

`crittografa.exe` e `decrypt.exe` sono lo stesso programma. `decrypt.exe` parte
direttamente in modalità decifratura.

## Uso

Doppio clic su `crittografa.exe`:

```
Cosa vuoi fare?
  1) cifrare file e cartelle (ogni file diventa .crtf)
  2) decifrare file .crtf
  3) chiudere una cartella in un solo file .crtf
  4) ripristinare una cartella da un file .crtf
  5) chiudere la cartella importante
  6) riaprire la cartella importante
Scelta:
```

La scelta **5** lavora su una cartella fissa:
`C:\Users\gioel\Desktop\Nuova cartella`. Chiede solo la password: non chiede il
percorso e non chiede se cancellare gli originali, perché li cancella sempre.
Per sicurezza, prima di cancellare riapre il contenitore e confronta ogni file
con l'originale (dimensione e SHA-256). Se un file non torna uguale, la cartella
resta al suo posto.

Se dentro la cartella c'è una voce che il contenitore non sa salvare (un
collegamento, un file speciale, o il programma stesso), il programma si ferma
prima di scrivere: non crea il contenitore e non cancella niente. Meglio un
errore che un file perso.

La scelta **6** fa il contrario: apre
`C:\Users\gioel\Desktop\Nuova cartella.crtf`, chiede solo la password e rimette
tutto in `C:\Users\gioel\Desktop\Nuova cartella`. Il file `.crtf` resta al suo
posto, così puoi riprovare se qualcosa va storto.

- `Percorso del file o della cartella:` — scrivilo o trascinalo nella finestra.
  Se lasci vuoto, usa la cartella **Desktop**.
- `Cancellare gli originali dopo aver cifrato? [s/N]:`
- `Password nuova:` e `Ripeti la password:` — i caratteri non si vedono.

Durante il lavoro una riga mostra percentuale, nome del file e tempo rimasto,
per esempio ` 42%  foto-2024.zip  restano 1m20s`. Se l'output va in un file o in
una pipe, la riga non compare.

Doppio clic su `decrypt.exe`: chiede solo la password e decifra tutto quello che
trova in Desktop, sia file singoli sia contenitori di cartella.

Dal terminale:

```
crittografa.exe Documenti\privato            cifra i file dentro
crittografa.exe -rimuovi Documenti\privato   cifra e cancella gli originali
crittografa.exe -d Documenti\privato         decifra i file .crtf
crittografa.exe -cartella -rimuovi Documenti\privato
                                             un solo file con tutta la cartella
crittografa.exe -apri Documenti\privato.crtf ripristina la cartella
crittografa.exe -apri x.crtf -dove D:\copia  ripristina in un'altra cartella
```

Le opzioni si possono scrivere anche dopo il percorso.

## Formato del file

```
0   .. 3    tipo: "CRT1" (file singolo) o "CRT2" (cartella in un contenitore)
4   .. 19   sale casuale, 16 byte
20  .. 27   base del nonce, 8 byte
28  ..      blocchi cifrati
```

- chiave = PBKDF2-HMAC-SHA256(password, sale, 600000 giri, 32 byte)
- AES-256-GCM, nonce di 12 byte = base (8 byte) + contatore big-endian (4 byte)
- blocchi in chiaro da 1 MiB; ogni blocco cifrato è blocco + 16 byte di tag
- `CRT2` contiene un archivio tar (percorsi con `/`) cifrato allo stesso modo

Un file vuoto ha solo l'intestazione, nessun blocco.

## Come ricompilare

Serve Go 1.24 o più recente. Dalla cartella del progetto:

```
go build -ldflags "-s -w" -o crittografa.exe .
go build -ldflags "-s -w -X main.buildMode=decrypt" -o decrypt.exe .
```

## Attenzione

- La password non è salvata da nessuna parte. Se la perdi, i dati sono persi.
- Serve il programma per decifrare: tieni una copia di `crittografa.exe`,
  `decrypt.exe` e `main.go` su una USB o in cloud.
- Non cifrare `C:\Windows`, `C:\Program Files`, `AppData` o l'intero disco:
  Windows non parte più.
- Tieni una copia dei file `.crtf` su un altro disco. Se il disco si guasta,
  la password non serve.
- Con la modalità file singoli il nome del file resta visibile
  (`bilancio.pdf.crtf`). Con `-cartella` no.
- Cancellare un file non lo cancella davvero su un SSD.
- Questo programma non cifra il disco intero. Per quello usa VeraCrypt o
  BitLocker.
