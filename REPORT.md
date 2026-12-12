# REPORT: eBPF Market Data Observer

## 1. Ce am implementat

**Observatorul (partea obligatorie).** Un program eBPF care urmărește un proces (după PID) și raportează o linie JSON pe secundă.

* `observer/observer.bpf.c` (kernel):
  * `duration_bucket()` mapează o durată în nanosecunde într-unul din cele 5 bucket-uri (<10 µs, <100 µs, <1 ms, <10 ms, ≥10 ms);
  * `on_sys_enter` salvează `bpf_ktime_get_ns()` în hash-ul `syscall_start`, cheia fiind `pid_tgid` (un cronometru per thread); un update eșuat incrementează `start_failures`;
  * `on_sys_exit` caută timestamp-ul (dacă lipsește, incrementează `unmatched_exits`), calculează durata, șterge intrarea, incrementează bucket-ul din `duration_hist` și `errors` dacă `ret < 0`;
  * `on_thread_exit` (`sched_process_exit`) șterge intrarea unui thread care a murit în mijlocul unui syscall (de exemplu `exit_group`, care nu se întoarce).
* `observer/main.c` (user space):
  * `read_totals()` citește map-ul `PERCPU_ARRAY` (câte o structură pe CPU) și însumează câmp cu câmp;
  * `stats_sub()` calculează diferența dintre două citiri, deci fiecare linie arată doar ultima secundă;
  * `syscall_count` este suma celor 5 bucket-uri.

## 2. Metodă

* Datele sunt generate cu `./run.sh <workload> <ipc> <consumer|producer>`, câte o rulare pentru fiecare dintre cele 18 combinații (3 workload-uri × 3 IPC × 2 roluri), în `analysis/results/*.json`.
* `updates.txt` din `market-data/` are doar ~100 de update-uri și se termină înainte să apuce observatorul să se atașeze (toate rulările dădeau 0 syscall-uri). Pentru **market-data** am folosit un feed de **2.000.000 de update-uri** (conținutul lui `updates__10k.txt` repetat de 200 de ori, un singur terminator la final). Fișierul original a fost restaurat după rulări.
* Rulările lungi au fost oprite manual sau automat după ~90 s; JSON-ul rămâne valid până în acel moment. Din acest motiv **durata rulărilor diferă** și nu compar totalurile brute, ci **apeluri pe mesaj** și durata totală.
* Zerourile de la sfârșitul fiecărei rulări (după ce procesul s-a terminat) sunt eliminate la analiză.
* Pentru confirmare am rulat `strace -c -f` pe consumer-ul shm.

## Cum se rulează

Totul se rulează din rădăcina proiectului (directorul cu `MODULE.bazel`).

**Compilare și rulare de demonstrație:**

```console
./build_and_run.sh [workload] [ipc] [role]
# exemplu:
./build_and_run.sh io-intensive unix producer
```

* valori implicite: `market-data shm consumer`;
* scriptul compilează cu `bazelisk build //...`, rulează `run.sh` cu o limită de timp (`MAX_SEC`, implicit 30 s) și afișează ultimele linii JSON plus un sumar (număr de eșantioane, syscall-uri, erori, histogramă);
* pentru `market-data` folosește temporar `updates__10k.txt` (feed-ul implicit e prea scurt ca observatorul să apuce să se atașeze) și restaurează fișierul original la final;
* rezultatul se scrie în `results/<workload>-<ipc>-<role>.json`.

**Observatorul direct:**

```console
sudo ./bazel-bin/observer/observer <PID>
```

**Structura directoarelor cu artefacte:**

| Director | Conținut |
|---|---|
| `analysis/results/` | datele folosite în acest raport (cele 18 rulări + `strace-shm-consumer.txt`) |
| `analysis/plots/` | graficele din raport, generate de `tools/plot.py` |
| `results/` | ieșirea `run.sh` și `build_and_run.sh`, suprascrisă la fiecare rulare |

Datele analizei sunt păstrate în `analysis/` tocmai ca `run.sh` să nu le suprascrie. Graficele se regenerează cu `python3 tools/plot.py` (necesită `python3-matplotlib`).

**Cerințe:** `clang`, `llvm`, `libbpf-dev`, `bpftool`, Bazelisk, kernel cu BTF (`/sys/kernel/btf/vmlinux`) și drepturi `sudo` pentru încărcarea programelor eBPF.

## 3. Rezultate

### 3.1 market-data (2.000.000 de update-uri)

| Rulare | Total syscall-uri | Apeluri / mesaj | Durată | Erori | Observație |
|---|---|---|---|---|---|
| net-consumer | 2.008.707 | ~1,00 | 66 s | 0% | |
| net-producer | 2.013.298 | ~1,01 | 84 s | 0% | |
| unix-producer | 2.013.093 | ~1,01 | 88 s | 0% | |
| unix-consumer | 1.070.368 | ~0,54 | 39 s | 0% | rulare întreruptă, incompletă |
| shm-consumer | 242.699 | ~0,12 | 12 s | 11,7% | |
| shm-producer | 183.588 | ~0,09 | 8 s | 32% | |

Rata de syscall-uri pe secundă este aproape aceeași la toate variantele (20.000-30.000/s), deci nu diferențiază mecanismele. Diferența apare în **cât costă un mesaj** și în **cât durează rularea**.

![Histograma market-data](analysis/plots/hist_market-data.png)

### 3.2 cpu-intensive

| Rulare | Durată | Apeluri/s | Observație |
|---|---|---|---|
| net-consumer | 22 s | 285 | |
| net-producer | 23 s | 432 | |
| shm-consumer | 84 s | ~0 | 1 singur syscall în toată rularea |
| unix-consumer | 25 s | ~0 | 9 syscall-uri în total |
| shm-producer, unix-producer | | 0 | niciun syscall observat |

### 3.3 io-intensive

| Rulare | Durată | Apeluri/s |
|---|---|---|
| net-consumer | 10 s | 2972 |
| unix-consumer | 10 s | 2958 |
| shm-consumer | 11 s | 2686 |
| shm-producer | 10 s | 1961 |
| unix-producer | 9 s | 1090 |
| net-producer | | 0 (vezi limitări) |

![Total syscall-uri](analysis/plots/totals.png)

## 4. Analiză

### 4.1 Care mecanism IPC face cele mai multe syscall-uri? De ce?

**Socket-urile (UNIX și TCP)**, cu aproximativ **un syscall pe mesaj** la fiecare capăt (2.008.707 apeluri pentru 2.000.000 de mesaje la net-consumer). Fiecare mesaj trebuie să treacă prin kernel: producer-ul face un `write`/`send`, consumer-ul un `read`/`recv`. Nu există o cale de a trimite date printr-un socket fără syscall.

Memoria partajată face de aproximativ 10 ori mai puține (0,09-0,12 apeluri pe mesaj) și rularea se termină de ~8 ori mai repede (8-12 s față de 66-88 s).

Rezervă: `unix-consumer` a fost oprit la 39 s și nu are valori complete, deci concluzia pentru UNIX se bazează pe `unix-producer`. De asemenea, nu am verificat explicit că shm a procesat tot feed-ul, deși durata scurtă sugerează că da.

### 4.2 De ce se comportă shm diferit de socket-uri?

* **Datele nu trec prin kernel.** Producer-ul scrie într-un buffer circular din memoria partajată, iar consumer-ul îl citește direct, fără syscall pe mesaj.
* **Sincronizarea trece totuși prin kernel.** `strace -c -f` pe consumer-ul shm a arătat 163.453 de syscall-uri, din care **162.831 sunt `futex`** (99,6% din timp). `futex` este folosit când buffer-ul este gol sau plin și un thread trebuie să aștepte. Deci shm nu face zero syscall-uri, ci syscall-uri de **sincronizare**, nu de **transfer**.

  | Syscall | Apeluri | Erori | % timp |
  |---|---|---|---|
  | futex | 162.831 | 35 | 99,62 |
  | write | 586 | 0 | 0,30 |
  | restul | câteva zeci în total | | ~0 |

* **Histograma diferă.** La shm, 60-69% din apeluri durează sub 10 µs, în timp ce la socket-uri aproximativ 99% se află în bucket-ul 10-100 µs. Un `futex` scurt este mai ieftin decât un `read`/`write` pe socket.
* **Erori la shm (11,7% consumer, 32% producer), 0% la socket-uri.** Ipoteza noastră este că sunt `futex` care returnează `EAGAIN`, când valoarea s-a schimbat între verificare și așteptare, în condiții de contenție. Este o **ipoteză**, nu o constatare: `strace` a raportat doar 35 de erori, iar `strace` încetinește procesul și schimbă ritmul contenției. Observatorul actual nu cunoaște numele syscall-ului, deci nu poate confirma. O defalcare pe syscall (vezi propunerile de extindere) ar rezolva întrebarea.

### 4.3 Cum se schimbă histograma între cpu-intensive și io-intensive?

* **cpu-intensive** face foarte puține syscall-uri. Calculul (Collatz) se petrece în user space: `shm-consumer` are **un singur** syscall în 84 s. Singurele variante cu un număr semnificativ de apeluri sunt cele pe TCP (~300-430/s), iar acolo ~98-99% sunt în bucket-ul 10-100 µs.
* **io-intensive** face ~2.000-3.000 syscall-uri/s. Histograma este mai împrăștiată: 50-65% în 10-100 µs, 30-40% în 100 µs-1 ms și până la ~9% în 1-10 ms (cel mai mult la `shm-producer`). Operațiile mici de I/O produc o coadă către latențe mai mari.

Histogramele cpu-intensive pentru shm și UNIX (1 și 9 apeluri) nu sunt semnificative statistic: „100% în <1 ms" înseamnă un singur apel. Același lucru explică cei 100% erori raportați de tabel la `cpu-intensive-shm-consumer` (un apel, cu eroare).

![Histograma cpu-intensive](analysis/plots/hist_cpu-intensive.png)
![Histograma io-intensive](analysis/plots/hist_io-intensive.png)

## 5. Bonus: grafice din `analysis/results/*.json`

**Ce face.** `tools/plot.py` citește toate fișierele `analysis/results/*.json`, elimină zerourile de la sfârșit și generează în `plots/`:

* `syscalls_over_time.png`: syscall-uri pe secundă pentru fiecare rulare (axa Y logaritmică);
* `hist_<workload>.png`: histograma duratelor, ca procent din apelurile fiecărei rulări, cu variantele alăturate;
* `totals.png`: totalul de syscall-uri pe rulare (scară logaritmică).

**Cum am măsurat.** Datele vin direct din liniile JSON produse de observator, rulat prin `run.sh` (secțiunea 2).

**Ce arată.** Diferențele de ordine de mărime între workload-uri (market-data cu ~10⁶ apeluri față de cpu-intensive cu ~10-10⁴), faptul că rata de syscall-uri pe secundă este similară între mecanisme, iar histograma deosebește shm de socket-uri.

![Syscall-uri în timp](analysis/plots/syscalls_over_time.png)

**Comparația cu `strace -c`** (secțiunea 4.2): am folosit-o pentru a identifica `futex` ca syscall dominant la shm. `strace` încetinește procesul semnificativ, deci numerele absolute nu sunt comparabile cu cele din observator; am folosit-o doar pentru **numele** syscall-urilor și proporțiile dintre ele. Rezultatul complet este în `analysis/results/strace-shm-consumer.txt` (dacă l-ai salvat).

## 6. Limitări

* **Feed mărit artificial** pentru market-data; rezultatele depind de el.
* **Rulări de durate diferite**, unele tăiate manual (de aceea compar apeluri pe mesaj, nu totaluri). `unix-consumer` este incomplet.
* **O singură rulare pentru fiecare combinație**, fără repetări, deci nu am măsurat variația.
* **Rulări cu zero apeluri observate:** `cpu-intensive-shm-producer`, `cpu-intensive-unix-producer` și `io-intensive-net-producer`. Primele două sunt plauzibile (producer-ul termină rapid sau nu face I/O). Pentru `io-intensive-net-producer` zero este suspect: observatorul s-a atașat probabil după terminarea lucrului sau procesul urmărit nu este cel care face I/O. Rezultatul nu este folosit în concluzii.
* **Observatorul nu cunoaște numele syscall-ului**, deci cauza erorilor din shm rămâne o ipoteză.
* **Overhead-ul observatorului nu a fost măsurat.**

## 7. Extinderi posibile

* Defalcare pe syscall (cheie `ctx->id`) cu număr de apeluri, durată și erori pe syscall, pentru a confirma `futex`/`EAGAIN` la shm.
* Opțiuni în linia de comandă (`-i`, `-d`, `-o`, `-v`).
* Măsurarea overhead-ului observatorului (aceeași rulare cu și fără observator).

## Bonus — Scheduler metrics

We monitored a Python process that slept for one second, then ran 40 cycles
of 80 ms of computation and 120 ms of sleep. The observer measured
3,238.668 ms of cumulative CPU time, 60 context switches, and 3 CPU
migrations. CPU utilization ranged from 39.936% to 40.084% over eight
steady-state samples, close to the expected 40%.

One steady-state sample reported 40.041% CPU utilization, 603.244 ms
blocked off-CPU, and 0.471 ms runnable off-CPU. Most waiting time in
that sample came from sleep rather than waiting for a CPU. Durations
are credited when a segment ends and can span sampling boundaries.

I used sched_switch to track when a thread starts and stops running on a CPU. When it stops, I add the time it spent running and count a context switch. I also used sched_migrate_task to count how often a thread moves to another CPU.

To split the time off the CPU, I record when the thread wakes up. The time before it wakes up is blocked time. The time after it wakes up, until it actually gets a CPU, is runnable delay.

In main.c, I add the counters from all CPUs and subtract the previous reading to get the values for the last sample. I tested it with a Python loop that did 80 ms of work and then slept for 120 ms. I expected about 40% CPU usage, and that’s what the observer showed. Most of the time off the CPU came from sleeping.

## Utilizarea unui LLM

Am folosit Claude (Anthropic) pentru implementarea scriptului Python care generează graficele din `results/*.json` (`tools/plot.py`), deoarece încă stăpânesc Python la nivel de începător. Raționamentul: voiam să văd vizual ce produce observatorul și să compar variantele IPC și workload-urile; am rulat scriptul pe datele mele. Am mai primit ajutor la depanarea mediului (Bazelisk, clang), la scriptul `build_and_run.sh`. 

