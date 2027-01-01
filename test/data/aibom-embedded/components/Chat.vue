<!-- <script>const old = { model: "commented-out-model" };</script> -->
<script lang="ts">
export type Props = { model: string; note: "a > b" };
</script>
<script setup lang="ts" generic="T extends Record<string, unknown>">
import OpenAI from "openai";

const form = { model: selected };
// model: "commented-model"
const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY });
await client.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
</script>
<template>
  <p>model: gpt-4o</p>
  <p>It's described at https://api.groq.com/openai/v1.</p>
  <el-form :model="form" v-model="selected"></el-form>
  <form action="https://api.mistral.ai/v1/chat/completions"></form>
</template>
