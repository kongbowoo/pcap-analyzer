<template>
  <div :class="['auth-wrap', { overlay: mode === 'password' }]">
    <section class="auth-card" :role="mode === 'password' ? 'dialog' : undefined" :aria-modal="mode === 'password' ? true : undefined" aria-labelledby="auth-title">
      <div class="auth-brand"><span>P</span><strong>PCAP ANALYZER</strong></div>
      <h1 id="auth-title">{{ mode === 'password' ? '修改密码' : registerMode ? '创建账号' : '登录分析工作台' }}</h1>
      <p class="auth-subtitle">{{ mode === 'password' ? '修改后需要使用新密码重新登录。' : '使用个人账号访问你的抓包分析任务。' }}</p>
      <p v-if="notice" class="auth-notice" role="status">{{ notice }}</p>
      <form @submit.prevent="submit">
        <label v-if="mode !== 'password'" for="pcap-username">用户名</label>
        <input v-if="mode !== 'password'" id="pcap-username" v-model.trim="username" autocomplete="username" required maxlength="32" :disabled="busy" />
        <label v-if="mode === 'password'" for="pcap-current-password">当前密码</label>
        <input v-if="mode === 'password'" id="pcap-current-password" v-model="oldPassword" type="password" autocomplete="current-password" required :disabled="busy" />
        <label for="pcap-password">{{ mode === 'password' ? '新密码' : '密码' }}</label>
        <input id="pcap-password" v-model="password" type="password" :autocomplete="registerMode || mode === 'password' ? 'new-password' : 'current-password'" required :minlength="registerMode || mode === 'password' ? 12 : undefined" maxlength="128" :disabled="busy" />
        <template v-if="registerMode || mode === 'password'">
          <label for="pcap-confirm">确认{{ mode === 'password' ? '新' : '' }}密码</label>
          <input id="pcap-confirm" v-model="confirm" type="password" autocomplete="new-password" required minlength="12" maxlength="128" :disabled="busy" />
          <small>密码至少 12 个字符（最多 128 字节）。</small>
        </template>
        <p v-if="error" class="auth-error" role="alert">{{ error }}</p>
        <button class="auth-submit" type="submit" :disabled="busy">{{ busy ? '处理中…' : mode === 'password' ? '保存新密码' : registerMode ? '注册账号' : '登录' }}</button>
      </form>
      <button v-if="mode === 'password'" class="auth-switch" @click="$emit('close')" :disabled="busy">取消</button>
      <button v-else class="auth-switch" @click="toggle" :disabled="busy">{{ registerMode ? '已有账号？登录' : '没有账号？注册' }}</button>
    </section>
  </div>
</template>
<script setup lang="ts">
import { ref } from 'vue'
import { api, type User } from '../api'
const props = withDefaults(defineProps<{mode?: 'login' | 'password'; notice?: string}>(), {mode: 'login', notice: ''})
const emit = defineEmits<{authenticated: [user: User]; close: []; 'password-changed': []}>()
const registerMode = ref(false)
const username = ref('')
const password = ref('')
const confirm = ref('')
const oldPassword = ref('')
const error = ref('')
const busy = ref(false)
function toggle(){registerMode.value = !registerMode.value; error.value = ''; password.value = ''; confirm.value = ''}
async function submit(){
  if(busy.value) return
  error.value = ''
  if((registerMode.value || props.mode === 'password') && password.value !== confirm.value){error.value = '两次输入的密码不一致。'; return}
  if((registerMode.value || props.mode === 'password') && new TextEncoder().encode(password.value).length > 128){error.value = '密码不能超过 128 字节。'; return}
  busy.value = true
  try{
    if(props.mode === 'password'){ await api.changePassword(oldPassword.value,password.value); emit('password-changed'); return }
    if(registerMode.value){ await api.register(username.value,password.value); registerMode.value=false }
    emit('authenticated', await api.login(username.value,password.value))
  }catch(e){error.value = e instanceof Error ? e.message : '操作失败，请稍后重试。'}
  finally{busy.value=false; password.value=''; confirm.value=''; oldPassword.value=''}
}
</script>
<style scoped>
.auth-wrap{min-height:100vh;display:grid;place-items:center;padding:1.3rem;background:radial-gradient(ellipse at 25% 15%,var(--panel-2) 0,transparent 55%),var(--sidebar)}
.auth-wrap.overlay{position:fixed;inset:0;z-index:100;background:#050a15c9;backdrop-filter:blur(5px)}
.auth-card{width:min(100%,420px);padding:2rem;border:1px solid var(--border);background:var(--panel);border-radius:16px;box-shadow:0 22px 64px #0006}
.auth-brand{display:flex;align-items:center;gap:.8rem;color:var(--text-dim);letter-spacing:.12em;font-size:.72rem;margin-bottom:1.5rem}
.auth-brand>span{display:grid;place-items:center;width:36px;height:36px;border-radius:9px;background:#426ce0;color:white;font-size:1.25rem;font-weight:800}
h1{font-size:1.35rem;color:var(--text);margin-bottom:.55rem}.auth-subtitle{font-size:.84rem;color:var(--text-dim);margin-bottom:1.5rem;line-height:1.6}
form{display:flex;flex-direction:column;gap:.55rem}label{font-size:.8rem;color:var(--text);margin-top:.3rem}
input{width:100%;border:1px solid var(--border);border-radius:8px;background:var(--panel-2);color:var(--text);padding:.75rem .8rem;min-height:44px}
input:focus{outline:2px solid #7096ff;outline-offset:2px}small{font-size:.72rem;color:var(--text-dim);line-height:1.5}
.auth-submit{margin-top:.75rem;min-height:44px;background:#4d7cff;color:#fff;font-weight:700;border-radius:8px}
.auth-switch{width:100%;background:transparent;color:var(--accent);font-size:.82rem;margin-top:.7rem;padding:.75rem}
.auth-error,.auth-notice{line-height:1.55;font-size:.82rem;padding:.7rem;border-radius:7px}.auth-error{background:#6a1e312b;color:var(--danger)}.auth-notice{background:#1f5d4533;color:var(--ok);margin-bottom:1rem}
@media(max-width:480px){.auth-card{padding:1.4rem}.auth-wrap{padding:1rem}}
</style>
