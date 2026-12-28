# Benchmarks

Starting a session, answering for the first time, encrypting and decrypting messages, and reading one that overtook 50 others.

A package of its own, so that nothing that depends on this one downloads the benchmark tool
([ordo-one/benchmark](https://github.com/ordo-one/benchmark)). Run it from the repository's folder:

```bash
xcrun swift package --package-path Benchmarks benchmark
```

Add `--filter '<name>.*'` for some of them. To see what a change did, keep the numbers from before it and compare:

```bash
xcrun swift package --package-path Benchmarks --allow-writing-to-package-directory benchmark baseline update before
```

```bash
xcrun swift package --package-path Benchmarks benchmark baseline compare before
```

Close other apps and compare runs of the same machine only. Allocations hardly vary between runs, so trust them
first. The tool reports success even when a benchmark fails: look for "failed with" in what it prints.

On Linux the tool also needs `libjemalloc-dev` (`apt-get install libjemalloc-dev`).
