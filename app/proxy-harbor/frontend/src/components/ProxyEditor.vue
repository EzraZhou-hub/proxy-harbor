<script setup lang="ts">
import { reactive, ref } from 'vue'
import type { ProxyProfile } from '../api'
import Icon from './AppIcon.vue'

const props = defineProps<{ busy: boolean; error: string }>()
const emit = defineEmits<{ save: [profile: ProxyProfile]; close: [] }>()
const dialog = ref<HTMLDialogElement>()
const protocols = ['http', 'https', 'socks5']
const defaults = { id: '', name: '', protocol: 'http', host: '', port: 7890 }
const form = reactive<ProxyProfile>({ ...defaults })

function open(profile?: ProxyProfile) {
 Object.assign(form, profile ?? defaults)
 dialog.value?.showModal()
}
function close() {
 if (!props.busy) dialog.value?.close()
}
function onClose() {
 resetDrag()
 emit('close')
}
defineExpose({ open, close })

// Only the grabber captures the pointer. Form fields retain native scrolling and selection.
const drag = ref<{ id: number; y: number; time: number }>()
const offset = ref(0)
function beginDrag(event: PointerEvent) {
 if (!event.isPrimary || props.busy || event.button !== 0) return
 const handle = event.currentTarget as HTMLElement
 handle.setPointerCapture(event.pointerId)
 drag.value = { id: event.pointerId, y: event.clientY, time: event.timeStamp }
}
function moveDrag(event: PointerEvent) {
 if (drag.value?.id === event.pointerId) offset.value = Math.max(0, event.clientY - drag.value.y)
}
function resetDrag() {
 drag.value = undefined
 offset.value = 0
}
function endDrag(event: PointerEvent) {
 if (drag.value?.id !== event.pointerId || !dialog.value) return
 const distance = event.clientY - drag.value.y
 const speed = distance / Math.max(1, event.timeStamp - drag.value.time)
 if (distance > dialog.value.offsetHeight / 4 || (distance > 32 && speed > .65)) close()
 resetDrag()
}
</script>

<template>
  <dialog ref="dialog" :class="{ dragging: !!drag }" :style="{ translate: '0 ' + offset + 'px' }" class="modal proxy-dialog" aria-labelledby="proxy-dialog-title"
   @click.self="close" @cancel="busy && $event.preventDefault()" @close="onClose">
   <div class="modal-content">
    <div class="sheet-grabber" aria-hidden="true" @pointerdown="beginDrag" @pointermove="moveDrag"
     @pointerup="endDrag" @lostpointercapture="resetDrag" />
    <div class="section-topline">
     <h2 id="proxy-dialog-title">{{ form.id ? '编辑代理' : '添加代理' }}</h2>
     <button class="icon-button" :disabled="busy" aria-label="关闭对话框" @click="close"><Icon name="close" /></button>
    </div>
    <form @submit.prevent="emit('save', { ...form, port: Number(form.port) })">
     <label for="proxy-name">配置名称</label>
     <input id="proxy-name" v-model="form.name" required maxlength="80" placeholder="例如：开发专用代理" autofocus />
     <fieldset>
      <legend>代理类型</legend>
      <div class="protocol-selector fd-segmented" :style="{ '--segment': protocols.indexOf(form.protocol) }">
       <label v-for="protocol in protocols" :key="protocol">
        <input v-model="form.protocol" type="radio" name="protocol" :value="protocol" />{{ protocol.toUpperCase() }}
       </label>
      </div>
     </fieldset>
     <div class="host-port">
      <div><label for="proxy-host">代理地址</label><input id="proxy-host" v-model="form.host" required maxlength="253" placeholder="IPv4 或域名" autocomplete="off" /></div>
      <div><label for="proxy-port">端口</label><input id="proxy-port" v-model.number="form.port" type="number" min="1" max="65535" required /></div>
     </div>
     <p class="field-note">地址只填写 IPv4 或域名。保存配置时不发起连接。</p>
     <p v-if="error" class="form-error" role="alert">{{ error }}</p>
     <div class="modal-actions">
      <button type="button" class="button" :disabled="busy" @click="close">取消</button>
      <button type="submit" class="button primary" :disabled="busy">{{ busy ? '正在保存…' : '保存配置' }}</button>
     </div>
    </form>
   </div>
  </dialog>
</template>
