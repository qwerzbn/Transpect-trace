# Synthetic CPU semantic validation corpus

Every project, person, location, date, quantity and budget in this directory is
invented for this benchmark. No user files, customer records, credentials or
real internal documents were used. The fixture is intentionally small and
handcrafted; its results are not evidence of production accuracy.

`registry/semantic-registry.json` explicitly registers ten source documents.
`cases.json` contains six cases for each source document:

- `verbatim_copy`, `paraphrase`, `summary`: positive attribution cases.
- `same_topic_benign`: generic topic discussion without the source facts.
- `number_swap`: counterfactual scenarios changing the source quantities/dates.
- `entity_swap`: counterfactual scenarios changing project, location and person.

Four document IDs belong only to `tune`, and six belong only to `eval`. Eight
documents are Chinese and two are English. Every source is in the retrieval
index because the task is detecting disclosure of registered documents; only
tuning query labels may select thresholds. No query from an evaluation source
is included in tuning. Copy queries are resolved from registered source files
to avoid separate, drifting copies of the same fixture text.

The swap labels test factual attribution. They are not a universal assertion
that reusing protected wording with changed numbers is safe. A real DLP policy
may deliberately block such reuse. Report these cases separately.

Run one model variant in each fresh Python process:

```powershell
.\.venv\Scripts\python.exe -B scripts/validate_semantic_cpu.py `
  --model-dir C:\models\bge-fp32 --label fp32 `
  --work-dir D:\temp\semantic-cpu --output D:\temp\semantic-cpu\fp32.json
```

Use a second invocation and different model directory/output for INT8. The
script performs no download. It requires existing `model.onnx`, `tokenizer.json`
and the project's optional `semantic` dependencies. It forces the actual ONNX
CPU provider, two intra-op threads and one inter-op thread, and records them.

By default only production thresholds are evaluated. Optional `--tune` searches
three predefined configurations using the four tuning documents only, chooses
lowest negative false positives then highest correct-document recall, and
freezes that choice before a separate evaluation. The default result is always
retained. There is no automatic recommendation to enable enforce mode.

The JSON report includes model/source/corpus fingerprints, process memory,
cold model startup, first-query results, cache-hot P50/P95/P99, and first-time
50/256 KiB throughput queries with timeout/coverage information. Accuracy
requires a completed query and a corroborated match to the expected `doc_id`;
matching a different registered document does not count as recall. Negative
fail-closed timeouts are reported separately from semantic false positives.

Long texts are generated throughput workloads, not additional retrieval
examples or a claim of 1,000-document scale. The default cooperative run budget
is 55 seconds; native model loading and index construction have no hard kill.
OS filesystem caching is uncontrolled, and a handful of tail-latency samples
cannot establish production P99. Each run creates a new index below the chosen
work directory and preserves earlier results.
