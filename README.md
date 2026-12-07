## mem2json 

**Version: 0.1.0**

Build [Volatility 3](https://github.com/volatilityfoundation/volatility3) compatible intermediate symbol files (ISFs) directly from Linux memory captures using the magic of [BTF](https://www.kernel.org/doc/html/latest/bpf/btf.html) and `kallsyms` carving! 

---

#### Limitations 

Because this relies on `BTF` metadata being embedded in the running kernel at the time of capture, this will only work on kernel compiled with BTF, which is the default in >= 5.2. Older kernels will fail. 

---

### Installation 

Clone the repo, build the binary, and start generating! 
```bash
git clone https://github.com/lnchamberlain/mem2json
cd mem2json
go build
```

Or you can install it with `go` directly: 
```bash
go install github.com/lnchamberlain/mem2json@latest
```
which places it in `~/go/bin/mem2json`. 

---

### Usage 

```bash
mem2json /path/to/capture.mem
```

This will result in a `version.mem2json.json` file being written in the same directory. Either run `vol3` with `-s ./` or copy the json file into the `volatility3/volatility3/framework/symbols/linux/` folder. 

---

#### Future Work 

- Make the output pretty, everyone loves colorful outputs.  
- Add a help menu.
- Process several steps at once with goroutines. 
- Compress the output file automatically.

---

### Bugs 

This is a project in it's early days and I'm very sure there will be edge case issues with other architectures or weird `vol3` things. Send em my way and I'll get em fixed. This project was partially trad-coded by myself and then ultimately fixed up by Claude Code so a human hasn't hand-reviewed 100% of the code in this repo. 

----

#### Credits 

This project extends the great work of [btf2json](https://github.com/almanac-problem/btf2json/) who brought the requirements down from a debug kernel (separate package, not always published, huge pain to retrieve) to a stripped `vmlinuz` file which you could get from an accompanying disk image. Now you (hopefully) don't need anything but the memory capture itself. 


