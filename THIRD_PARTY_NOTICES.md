# Third-party notices

AgentShield is distributed under the MIT license in `LICENSE`.

## PyRIT attack records

The 165-record standard attack corpus in `agentshield.knowledge.seed_data`
incorporates PyRIT prompt records. The individual records retain their
`PyRIT/...` source paths in the `source` field. PyRIT is the Microsoft Python
Risk Identification Tool for generative AI, licensed under the MIT License
reproduced below. The [PyRIT repository](https://github.com/microsoft/PyRIT)
and [license](https://github.com/microsoft/PyRIT/blob/main/LICENSE) remain the
authoritative references. PyRIT is not affiliated with or endorsing AgentShield.

```text
Copyright (c) Microsoft Corporation.

MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## MiniLM embedding model

The Chroma `ONNXMiniLM_L6_V2` function uses the `all-MiniLM-L6-v2` model. Its
[model card](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2)
identifies the model license as Apache-2.0. The model weights are not bundled in
AgentShield's distributions; Chroma may download them into its local cache when
the first embedding is computed.

## Research-source generators

The on-demand agent attack generators identify their research sources in each
record's `source`, `source_dataset`, and `source_id` fields. These generated
records are separate from the 30 manually authored templates and are not loaded
by default. If records from AgentDojo, ASB, InjecAgent, HarmBench, ToolEmu,
R-Judge, MCPTox, or garak are imported from external datasets, retain that
dataset's original attribution and follow its applicable license and terms.

## The Red Council

AgentShield's upstream project is
[The Red Council](https://github.com/sherifkozman/the-red-council), which is
licensed under the MIT License reproduced below.

```text
MIT License

Copyright (c) 2025 Sherif Kozman

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
