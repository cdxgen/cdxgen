<SCRIPT context="module" data-note="1 > 0">
  import Anthropic from "@anthropic-ai/sdk";
</SCRIPT>
<script lang="ts">
  export let model: string;
  const request = { model: selected };
  const client = new Anthropic();
  client.messages.create({ model: "claude-haiku-4-5", messages: [] });
</script>
<p>it's model: gpt-4o</p>
<Picker {model} bind:model={selected} />
<script type="application/ld+json">{ model: "json-ld-model" }</script>
<svelte:head><script>
  const late = { model: "gpt-4.1-mini" };
