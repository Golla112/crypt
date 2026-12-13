// crittografa.exe - cifra e decifra file e cartelle con la password scelta dall'utente.
// AES-256-GCM a blocchi + chiave derivata con PBKDF2-HMAC-SHA256.
//
// Due modi di lavoro:
//   - file singoli: ogni file diventa nome.est.crtf
//   - contenitore: una cartella intera diventa un solo file .crtf (nomi compresi)
package main

import (
	"archive/tar"
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	chunkSize  = 1 << 20 // 1 MiB in chiaro per blocco
	tagSize    = 16
	keyLen     = 32
	saltSize   = 16
	nonceSize  = 12
	iterations = 600000

	tagFile  = "CRT1" // file singolo
	tagDir   = "CRT2" // cartella in un contenitore
	suffix   = ".crtf"
	hdrLen   = len(tagFile) + saltSize + (nonceSize - 4)
	menuText = `Cosa vuoi fare?
  1) cifrare file e cartelle (ogni file diventa .crtf)
  2) decifrare file .crtf
  3) chiudere una cartella in un solo file .crtf
  4) ripristinare una cartella da un file .crtf
  5) chiudere la cartella importante
  6) riaprire la cartella importante
Scelta: `
)

var (
	stdin    = bufio.NewReader(os.Stdin)
	password      string
	keys          = map[string][]byte{}
	cachePassword string

	// buildMode vale "decrypt" nella copia decrypt.exe.
	buildMode string

	// importantFolder e' la cartella delle scelte 5 e 6.
	importantFolder = `C:\Users\gioel\Desktop\Nuova cartella`
)

func main() {
	opts := options{}
	flag.BoolVar(&opts.decrypt, "d", false, "decifra i file .crtf")
	flag.BoolVar(&opts.container, "cartella", false, "chiudi la cartella in un solo file .crtf")
	flag.BoolVar(&opts.open, "apri", false, "ripristina una cartella da un file .crtf")
	flag.BoolVar(&opts.remove, "rimuovi", false, "dopo il successo cancella gli originali")
	flag.StringVar(&opts.dest, "dove", "", "cartella di destinazione per -apri")
	flag.Usage = usage
	// Le opzioni si possono scrivere anche dopo il percorso.
	flag.CommandLine.Parse(reorderArgs(os.Args[1:]))

	path := flag.Arg(0)
	if path == "" {
		// Avvio con doppio clic: nessun argomento.
		if buildMode == "decrypt" {
			opts.decrypt = true
			path = defaultFolder()
			if path == "" {
				fail(errors.New("non trovo la cartella Desktop"))
			}
			fmt.Printf("decrypt.exe: cerco i file cifrati in %s\n", path)
		} else {
			opts, path = interactive()
		}
	}

	var err error
	if opts.decrypt || opts.open {
		password, err = askPassword("Password: ", false)
	} else {
		password, err = askPassword("Password nuova: ", true)
	}
	if err != nil {
		fail(err)
	}

	switch {
	case opts.open:
		err = openContainer(path, opts.dest, opts.remove, false)
	case opts.container:
		out := path + suffix
		err = makeContainer(path, out, opts.remove, opts.verify)
	case opts.decrypt:
		err = processFiles(path, true, opts.remove)
	default:
		err = processFiles(path, false, opts.remove)
	}

	if err != nil {
		fail(err)
	}
	fmt.Println("Fatto, senza errori.")
	pause()
}

// reorderArgs porta le opzioni davanti ai percorsi, cosi'
// "crittografa.exe -apri x.crtf -dove D:\copia" funziona.
func reorderArgs(args []string) []string {
	var flags, paths []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-dove" || a == "--dove" {
			flags = append(flags, a)
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			continue
		}
		paths = append(paths, a)
	}
	return append(flags, paths...)
}

type options struct {
	decrypt   bool
	container bool
	open      bool
	remove    bool
	verify    bool
	dest      string
}

// interactive chiede cosa fare e quale percorso usare, quando il programma
// si apre con un doppio clic (nessun argomento). Un percorso vuoto non fa
// niente: il programma non tocca il PC.
func interactive() (options, string) {
	var o options
	fmt.Print(menuText)
	choice := strings.TrimSpace(askLine(""))
	switch choice {
	case "", "1":
	case "2":
		o.decrypt = true
	case "3":
		o.container = true
	case "4":
		o.open = true
	case "6":
		// Riapre la cartella importante: solo la password.
		cont := importantFolder + suffix
		if _, err := os.Stat(cont); err != nil {
			fail(fmt.Errorf("non trovo %s: prima cifra la cartella con la scelta 5", cont))
		}
		o.open = true
		fmt.Printf("Cartella importante: %s\n", cont)
		return o, cont
	case "5":
		// Cartella fissa: non chiedo il percorso ne' se cancellare gli
		// originali. Prima di cancellare, il contenitore viene controllato.
		if fi, err := os.Stat(importantFolder); err != nil || !fi.IsDir() {
			fail(fmt.Errorf("non trovo la cartella %s", importantFolder))
		}
		o.container = true
		o.remove = true
		o.verify = true
		fmt.Printf("Cartella importante: %s\n", importantFolder)
		return o, importantFolder
	default:
		fail(fmt.Errorf("scelta non valida: %q", choice))
	}

	prompt := "Percorso del file o della cartella: "
	if o.open {
		prompt = "Percorso del file .crtf: "
	} else if o.container {
		prompt = "Cartella da chiudere in un solo file: "
	}
	fmt.Println("Puoi anche trascinare il file o la cartella dentro questa finestra.")

	path := strings.Trim(strings.TrimSpace(askLine(prompt)), "\"")
	if path == "" {
		path = defaultFolder()
		if path == "" {
			fail(errors.New("non trovo la cartella Desktop"))
		}
		fmt.Printf("Percorso vuoto: uso la cartella %s\n", path)
	}

	if o.open {
		o.dest = strings.Trim(strings.TrimSpace(askLine("Dove ripristinare (Invio = dove era prima): ")), "\"")
		return o, path
	}

	domanda := "Cancellare gli originali dopo aver cifrato? [s/N]: "
	if o.decrypt {
		domanda = "Cancellare i file .crtf dopo aver decifrato? [s/N]: "
	}
	ans := strings.ToLower(strings.TrimSpace(askLine(domanda)))
	o.remove = ans == "s" || ans == "si" || ans == "sì"
	return o, path
}

func usage() {
	fmt.Fprintf(os.Stderr, `Uso:
  crittografa.exe [opzioni] <file o cartella>
  crittografa.exe            (doppio clic: ti chiede cosa fare, Invio = Desktop)
  decrypt.exe                (decifra tutto quello che trova in Desktop)

Opzioni:
  -d          decifra i file .crtf
  -cartella   chiudi la cartella in un solo file .crtf (nomi compresi)
  -apri       ripristina una cartella da un file .crtf
  -dove <dir> cartella di destinazione per -apri
  -rimuovi    dopo il successo cancella gli originali

Esempi:
  crittografa.exe Documenti\importante.pdf
  crittografa.exe -rimuovi Documenti\privato
  crittografa.exe -d Documenti\privato
  scelta 5 nel menu: chiude la cartella importante, chiede solo la password
  scelta 6 nel menu: la riapre, chiede solo la password

  crittografa.exe -cartella -rimuovi Documenti\privato
  crittografa.exe -apri Documenti\privato.crtf -dove D:\ripristino
`)
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "Errore: %v\n", err)
	pause()
	os.Exit(1)
}

// ---------- password ----------

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

func askLine(prompt string) string {
	fmt.Print(prompt)
	line, _ := stdin.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

func askPassword(prompt string, confirm bool) (string, error) {
	first, err := readHidden(prompt)
	if err != nil {
		return "", err
	}
	if first == "" {
		return "", errors.New("password vuota")
	}
	if confirm {
		second, err := readHidden("Ripeti la password: ")
		if err != nil {
			return "", err
		}
		if first != second {
			return "", errors.New("le password non sono uguali")
		}
	}
	return first, nil
}

// readHidden legge una riga senza mostrarla, quando lo stdin e' un terminale.
func readHidden(prompt string) (string, error) {
	fmt.Print(prompt)

	h := syscall.Handle(os.Stdin.Fd())
	var oldMode uint32
	hidden := false
	if err := syscall.GetConsoleMode(h, &oldMode); err == nil {
		const enableEcho = 0x0004
		if r, _, _ := procSetConsoleMode.Call(uintptr(h), uintptr(oldMode&^enableEcho)); r != 0 {
			hidden = true
		}
	}

	line, err := stdin.ReadString('\n')

	if hidden {
		procSetConsoleMode.Call(uintptr(h), uintptr(oldMode))
	}
	fmt.Println()

	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func pause() {
	h := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return // stdin non e' un terminale: nessuna pausa
	}
	fmt.Print("Premi Invio per chiudere...")
	stdin.ReadString('\n')
}

// ---------- chiavi ----------

// selfPath e' il percorso del programma in esecuzione: non lo cifriamo mai,
// cosi' si puo' sempre tornare indietro.
var selfPath = func() string {
	if p, err := os.Executable(); err == nil {
		return strings.ToLower(p)
	}
	return ""
}()

// isSelf dice se il file e' il programma stesso o il suo gemello decrypt.exe:
// quelli non si cifrano mai.
func isSelf(p string) bool {
	if selfPath != "" && strings.ToLower(p) == selfPath {
		return true
	}
	switch strings.ToLower(filepath.Base(p)) {
	case "crittografa.exe", "decrypt.exe":
		return true
	}
	return false
}

// defaultFolder e' la cartella usata quando non scrivi un percorso.
func defaultFolder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	for _, name := range []string{"Desktop", "Scrivania"} {
		p := filepath.Join(home, name)
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return p
		}
	}
	return ""
}

// peekKind legge i primi 4 byte e dice se e' un file singolo o un contenitore.
func peekKind(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := make([]byte, 4)
	if _, err := io.ReadFull(f, h); err != nil {
		return "", errors.New("file troppo corto o rovinato")
	}
	return string(h), nil
}

// restoreOne decifra un .crtf qualunque: file singolo o contenitore di cartella.
// Con remove cancella il .crtf dopo il ripristino.
func restoreOne(path string, remove bool) error {
	kind, err := peekKind(path)
	if err != nil {
		return err
	}
	if kind == tagDir {
		return openContainer(path, "", remove, false)
	}
	if err := decryptFile(path); err != nil {
		return err
	}
	if remove {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("file decifrato, ma non ho potuto cancellare il .crtf: %v", err)
		}
	}
	return nil
}

func keyFor(salt []byte) ([]byte, error) {
	// Se la password cambia, le chiavi vecchie non valgono piu'.
	if cachePassword != password {
		keys = map[string][]byte{}
		cachePassword = password
	}
	if k, ok := keys[string(salt)]; ok {
		return k, nil
	}
	k, err := pbkdf2.Key(sha256.New, password, salt, iterations, keyLen)
	if err != nil {
		return nil, err
	}
	keys[string(salt)] = k
	return k, nil
}

// ---------- barra di avanzamento ----------

// progress mostra percentuale, file corrente e tempo rimasto. Disegna solo
// quando l'uscita e' una finestra terminale; con l'uscita in un file non scrive.
type progress struct {
	total   int64
	done    int64
	label   string
	start   time.Time
	last    time.Time
	tty     bool
	lastLen int
}

func newProgress(total int64, label string) *progress {
	p := &progress{total: total, label: label, start: time.Now(), tty: isTerminal(os.Stdout)}
	if p.tty {
		p.draw()
	}
	return p
}

func isTerminal(f *os.File) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil
}

func (p *progress) add(n int) {
	if p == nil || !p.tty || p.total <= 0 {
		return
	}
	p.done += int64(n)
	if p.done >= p.total || time.Since(p.last) >= 100*time.Millisecond {
		p.last = time.Now()
		p.draw()
	}
}

func (p *progress) finish() {
	if p == nil || !p.tty {
		return
	}
	if p.total > 0 {
		p.done = p.total
	}
	p.draw()
	fmt.Println()
}

func (p *progress) draw() {
	percent := 100
	if p.total > 0 {
		percent = int(p.done * 100 / p.total)
		if percent > 100 {
			percent = 100
		}
	}
	resto := ""
	if p.done > 0 && p.total > p.done {
		elapsed := time.Since(p.start)
		rimanente := time.Duration(float64(elapsed) * float64(p.total-p.done) / float64(p.done))
		resto = "  restano " + shortDuration(rimanente)
	}
	label := p.label
	if len(label) > 38 {
		label = "..." + label[len(label)-35:]
	}
	line := fmt.Sprintf("%3d%%  %s%s", percent, label, resto)
	fmt.Printf("\r%s%s", line, strings.Repeat(" ", max(0, p.lastLen-len(line))))
	p.lastLen = len(line)
}

func shortDuration(d time.Duration) string {
	switch {
	case d < time.Second:
		return "meno di 1s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	default:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
}

func fileSize(f *os.File) int64 {
	if st, err := f.Stat(); err == nil {
		return st.Size()
	}
	return 0
}

// countingReader racconta alla barra quanto e' stato letto.
type countingReader struct {
	r io.Reader
	p *progress
}

func (c countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		c.p.add(n)
	}
	return n, err
}

// ---------- cifratura a blocchi ----------

// encryptStream scrive l'intestazione (tipo, sale, base) e poi i blocchi cifrati.
func encryptStream(dst io.Writer, src io.Reader, kind string, prog *progress) error {
	if prog != nil {
		src = countingReader{r: src, p: prog}
	}
	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	key, err := keyFor(salt)
	if err != nil {
		return err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}

	base := make([]byte, nonceSize-4)
	if _, err := io.ReadFull(rand.Reader, base); err != nil {
		return err
	}

	hdr := make([]byte, 0, hdrLen)
	hdr = append(hdr, kind...)
	hdr = append(hdr, salt...)
	hdr = append(hdr, base...)
	if _, err := dst.Write(hdr); err != nil {
		return err
	}

	nonce := make([]byte, nonceSize)
	copy(nonce, base)
	buf := make([]byte, chunkSize)
	var counter uint32

	for {
		n, rerr := io.ReadFull(src, buf)
		if n > 0 {
			binary.BigEndian.PutUint32(nonce[len(base):], counter)
			if _, err := dst.Write(gcm.Seal(nil, nonce, buf[:n], nil)); err != nil {
				return err
			}
			counter++
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// decryptStream legge l'intestazione, controlla il tipo e scrive il contenuto in chiaro.
func decryptStream(dst io.Writer, src io.Reader, prog *progress) (string, error) {
	if prog != nil {
		src = countingReader{r: src, p: prog}
	}
	hdr := make([]byte, hdrLen)
	if _, err := io.ReadFull(src, hdr); err != nil {
		return "", errors.New("file troppo corto o rovinato")
	}
	kind := string(hdr[:4])
	if kind != tagFile && kind != tagDir {
		return "", errors.New("questo file non e' stato criptato da questo programma")
	}
	salt := hdr[4 : 4+saltSize]
	base := hdr[4+saltSize:]

	key, err := keyFor(salt)
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, nonceSize)
	copy(nonce, base)
	buf := make([]byte, chunkSize+tagSize)
	var counter uint32

	for {
		n, rerr := io.ReadFull(src, buf)
		if n > 0 {
			binary.BigEndian.PutUint32(nonce[len(base):], counter)
			pt, err := gcm.Open(nil, nonce, buf[:n], nil)
			if err != nil {
				return "", errors.New("password sbagliata o file rovinato")
			}
			if _, err := dst.Write(pt); err != nil {
				return "", err
			}
			counter++
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			return kind, nil
		}
		if rerr != nil {
			return "", rerr
		}
	}
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ---------- file singoli ----------

func processFiles(root string, decrypt, removePlain bool) error {
	files, err := collect(root, decrypt)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Println("Nessun file da elaborare.")
		return nil
	}
	fmt.Printf("%d file da elaborare.\n", len(files))

	errs := 0
	for _, f := range files {
		var err error
		if decrypt {
			err = restoreOne(f, removePlain)
		} else {
			err = encryptFile(f, removePlain)
		}
		if err != nil {
			errs++
			fmt.Printf("ERRORE  %s: %v\n", f, err)
			continue
		}
		if decrypt {
			fmt.Printf("ok      %s\n", f)
		} else {
			fmt.Printf("ok      %s%s\n", f, suffix)
		}
	}
	if errs > 0 {
		return fmt.Errorf("%d file non elaborati", errs)
	}
	return nil
}

func collect(root string, decrypt bool) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if decrypt && !strings.HasSuffix(root, suffix) {
			return nil, fmt.Errorf("%s non e' un file %s", root, suffix)
		}
		if !decrypt && strings.HasSuffix(root, suffix) {
			return nil, fmt.Errorf("%s e' gia' criptato", root)
		}
		return []string{root}, nil
	}

	var files []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || strings.HasSuffix(d.Name(), ".part") {
			return nil
		}
		if isSelf(p) {
			fmt.Printf("salto il programma  %s\n", p)
			return nil
		}
		isCrypted := strings.HasSuffix(d.Name(), suffix)
		if decrypt == isCrypted {
			files = append(files, p)
		}
		return nil
	})
	return files, err
}

func encryptFile(path string, removePlain bool) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()

	prog := newProgress(fileSize(in), filepath.Base(path))

	outPath := path + suffix
	tmpPath := outPath + ".part"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		out.Close()
		if !done {
			os.Remove(tmpPath)
		}
	}()

	if err := encryptStream(out, in, tagFile, prog); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	done = true
	prog.finish()

	// Chiudi il file in chiaro prima di cancellarlo: su Windows non si
	// puo' cancellare un file ancora aperto.
	if err := in.Close(); err != nil {
		return err
	}
	if removePlain {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("file criptato, ma non ho potuto cancellare l'originale: %v", err)
		}
	}
	return nil
}

func decryptFile(path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()

	outPath := strings.TrimSuffix(path, suffix)
	prog := newProgress(fileSize(in), filepath.Base(outPath))
	tmpPath := outPath + ".part"
	out, err := os.Create(tmpPath)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		out.Close()
		if !done {
			os.Remove(tmpPath)
		}
	}()

	kind, err := decryptStream(out, in, prog)
	if err != nil {
		return err
	}
	if kind != tagFile {
		return errors.New("questo e' un contenitore di cartella: usa -apri")
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	done = true
	prog.finish()
	return nil
}

// ---------- cartella in un solo file ----------

func makeContainer(srcDir, outFile string, removeSrc, verify bool) error {
	srcAbs, err := filepath.Abs(srcDir)
	if err != nil {
		return err
	}
	info, err := os.Stat(srcAbs)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s non e' una cartella", srcDir)
	}
	outAbs, err := filepath.Abs(outFile)
	if err != nil {
		return err
	}
	if strings.HasPrefix(outAbs+string(os.PathSeparator), srcAbs+string(os.PathSeparator)) {
		return errors.New("il file .crtf non puo' stare dentro la cartella da chiudere")
	}

	tmp, err := os.CreateTemp(filepath.Dir(outAbs), "crittografa-*.tar")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	// Se dobbiamo cancellare gli originali, prima controlliamo che dentro
	// si possa cifrare tutto: una voce saltata andrebbe persa.
	if removeSrc {
		if err := checkFolderForRemoval(srcAbs); err != nil {
			return err
		}
	}

	fmt.Println("Preparo la lista dei file...")
	tw := tar.NewWriter(tmp)
	count := 0
	seen := 0
	walkErr := filepath.WalkDir(srcAbs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcAbs, p)
		if err != nil || rel == "." {
			return err
		}
		if isSelf(p) {
			fmt.Printf("salto il programma  %s\n", rel)
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			fmt.Printf("salto il collegamento  %s\n", rel)
			return nil
		}
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			fmt.Printf("salto il file speciale %s\n", rel)
			return nil
		}
		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if fi.IsDir() {
			name += "/"
		}
		hdr.Name = name
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		f.Close()
		if err != nil {
			return err
		}
		count++
		seen++
		if seen%5000 == 0 {
			fmt.Printf("... %d file aggiunti\n", seen)
		}
		return nil
	})
	if walkErr != nil {
		tw.Close()
		return walkErr
	}
	if err := tw.Close(); err != nil {
		return err
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}

	prog := newProgress(fileSize(tmp), filepath.Base(outAbs))

	partPath := outAbs + ".part"
	out, err := os.Create(partPath)
	if err != nil {
		return err
	}
	done := false
	defer func() {
		out.Close()
		if !done {
			os.Remove(partPath)
		}
	}()

	if err := encryptStream(out, tmp, tagDir, prog); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(partPath, outAbs); err != nil {
		return err
	}
	done = true
	prog.finish()

	fmt.Printf("cartella chiusa: %s (%d file)\n", outAbs, count)

	if verify {
		fmt.Println("Controllo: riapro il contenitore e confronto i file...")
		if err := verifyContainer(outAbs, srcAbs); err != nil {
			return fmt.Errorf("contenitore creato ma il controllo e' fallito, non ho cancellato la cartella: %v", err)
		}
	}

	tmp.Close()
	if removeSrc {
		if err := os.RemoveAll(srcAbs); err != nil {
			return fmt.Errorf("contenitore creato, ma non ho potuto cancellare la cartella: %v", err)
		}
	}
	return nil
}

func openContainer(container, dest string, removeContainer, quiet bool) error {
	if !strings.HasSuffix(container, suffix) {
		return fmt.Errorf("%s non ha l'estensione %s", container, suffix)
	}
	destAbs := dest
	if destAbs == "" {
		destAbs = strings.TrimSuffix(container, suffix)
	}
	destAbs, err := filepath.Abs(destAbs)
	if err != nil {
		return err
	}
	if entries, err := os.ReadDir(destAbs); err == nil && len(entries) > 0 {
		return fmt.Errorf("%s esiste gia' e non e' vuota: scegli un'altra cartella con -dove", destAbs)
	}

	in, err := os.Open(container)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp("", "crittografa-*.tar")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	defer tmp.Close()

	prog := newProgress(fileSize(in), filepath.Base(container))
	kind, err := decryptStream(tmp, in, prog)
	if err != nil {
		return err
	}
	prog.finish()
	if kind != tagDir {
		return errors.New("questo file e' un file singolo: usa -d")
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := os.MkdirAll(destAbs, 0o755); err != nil {
		return err
	}

	tr := tar.NewReader(tmp)
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		target, err := safeJoin(destAbs, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode).Perm()
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode|0o200)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			os.Chtimes(target, time.Now(), hdr.ModTime)
			count++
		}
	}

	if !quiet {
		fmt.Printf("cartella ripristinata: %s (%d file)\n", destAbs, count)
	}

	if removeContainer {
		if err := in.Close(); err != nil {
			return err
		}
		if err := os.Remove(container); err != nil {
			return fmt.Errorf("cartella ripristinata, ma non ho potuto cancellare il contenitore: %v", err)
		}
	}
	return nil
}

// verifyContainer riapre il contenitore in una cartella temporanea e confronta
// ogni file con l'originale (dimensione e SHA-256).
func verifyContainer(container, srcDir string) error {
	tmpDir, err := os.MkdirTemp("", "crittografa-controllo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	if err := openContainer(container, tmpDir, false, true); err != nil {
		return err
	}

	srcAbs, err := filepath.Abs(srcDir)
	if err != nil {
		return err
	}

	checked := 0
	err = filepath.WalkDir(srcAbs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() || isSelf(p) {
			return nil
		}
		rel, err := filepath.Rel(srcAbs, p)
		if err != nil {
			return err
		}
		if err := sameFile(p, filepath.Join(tmpDir, rel)); err != nil {
			return fmt.Errorf("%s: %v", rel, err)
		}
		checked++
		return nil
	})
	if err != nil {
		return err
	}
	if checked == 0 {
		return errors.New("nessun file da confrontare")
	}
	fmt.Printf("Controllo: %d file riletti e identici.\n", checked)
	return nil
}

// sameFile dice se due file hanno la stessa dimensione e lo stesso SHA-256.
func sameFile(a, b string) error {
	sumA, sizeA, err := fileHash(a)
	if err != nil {
		return err
	}
	sumB, sizeB, err := fileHash(b)
	if err != nil {
		return fmt.Errorf("non riesco a rileggere la copia: %v", err)
	}
	if sizeA != sizeB {
		return fmt.Errorf("dimensione diversa: %d invece di %d", sizeB, sizeA)
	}
	if sumA != sumB {
		return errors.New("contenuto diverso")
	}
	return nil
}

func fileHash(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// checkFolderForRemoval controlla che dentro la cartella non ci siano voci che
// il contenitore non salva (collegamenti, file speciali, il programma stesso).
// Se ce ne sono, la cartella non va cancellata: i file andrebbero persi.
func checkFolderForRemoval(srcAbs string) error {
	var problemi []string
	err := filepath.WalkDir(srcAbs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch {
		case isSelf(p):
			problemi = append(problemi, p+" (e' il programma)")
		case d.Type()&os.ModeSymlink != 0:
			problemi = append(problemi, p+" (collegamento)")
		case !d.Type().IsRegular():
			problemi = append(problemi, p+" (file speciale)")
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(problemi) == 0 {
		return nil
	}
	estremi := problemi
	if len(estremi) > 5 {
		estremi = estremi[:5]
	}
	voce := "voci"
	if len(problemi) == 1 {
		voce = "voce"
	}
	return fmt.Errorf("in questa cartella c'e' %d %s che non posso cifrare, quindi non ho fatto niente e non ho cancellato nulla:\n  %s",
		len(problemi), voce, strings.Join(estremi, "\n  "))
}

func safeJoin(root, name string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(name))
	if filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" || clean == ".." ||
		strings.HasPrefix(clean, ".."+string(os.PathSeparator)) || clean == "." {
		return "", fmt.Errorf("percorso non sicuro nel contenitore: %s", name)
	}
	return filepath.Join(root, clean), nil
}
