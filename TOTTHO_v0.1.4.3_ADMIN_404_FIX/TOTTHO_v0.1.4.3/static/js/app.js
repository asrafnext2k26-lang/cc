(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const csrf = () => $('meta[name="csrf-token"]')?.content || '';
  const toastRegion = $('#toastRegion');

  function toast(message, type = 'success') {
    if (!toastRegion) return;
    const node = document.createElement('div');
    node.className = `toast ${type}`;
    node.textContent = message || 'সম্পন্ন হয়েছে।';
    toastRegion.appendChild(node);
    window.setTimeout(() => node.remove(), 3600);
  }

  async function api(url, method = 'GET', payload = null, formData = false) {
    const headers = { 'X-CSRF-Token': csrf() };
    let body;
    if (payload !== null) {
      if (formData) body = payload;
      else { headers['Content-Type'] = 'application/json'; body = JSON.stringify(payload); }
    }
    const response = await fetch(url, { method, headers, body, credentials: 'same-origin' });
    let result;
    try { result = await response.json(); }
    catch { throw new Error(`সার্ভার থেকে অপ্রত্যাশিত উত্তর এসেছে (${response.status})`); }
    if (!response.ok || !result.ok) {
      throw new Error(result?.error?.message || `অনুরোধ ব্যর্থ হয়েছে (${response.status})`);
    }
    return result;
  }

  function formObject(form) {
    const object = {};
    for (const [key, value] of new FormData(form).entries()) {
      const field = form.elements.namedItem(key);
      if (field && field.type === 'checkbox') object[key] = field.checked;
      else object[key] = value;
    }
    $$('input[type="checkbox"]', form).forEach(field => { object[field.name] = field.checked; });
    return object;
  }

  function setBusy(form, busy) {
    form.dataset.busy = busy ? '1' : '0';
    $$('button[type="submit"],button:not([type])', form).forEach(button => {
      if (!button.dataset.originalLabel) button.dataset.originalLabel = button.textContent;
      button.disabled = busy;
      button.textContent = busy ? 'প্রক্রিয়াধীন...' : button.dataset.originalLabel;
    });
  }

  function go(next) { window.location.assign(next || '/'); }
  function emailValue() {
    const query = new URLSearchParams(window.location.search).get('email');
    return query || sessionStorage.getItem('tottho_pending_email') || '';
  }

  function initAuth() {
    const signup = $('[data-auth-form="signup"]');
    if (signup) signup.addEventListener('submit', async event => {
      event.preventDefault(); setBusy(signup, true);
      try {
        const result = await api('/api/v1/auth/signup/start', 'POST', formObject(signup));
        const email = result.data.email;
        sessionStorage.setItem('tottho_pending_email', email);
        if (result.data.dev_otp) sessionStorage.setItem('tottho_dev_otp', result.data.dev_otp);
        go(`/name-setup?email=${encodeURIComponent(email)}`);
      } catch (error) { toast(error.message, 'error'); setBusy(signup, false); }
    });

    const nameForm = $('[data-auth-form="name"]');
    if (nameForm) {
      const email = emailValue();
      const label = $('[data-email-label]'); if (label) label.textContent = email;
      nameForm.addEventListener('submit', async event => {
        event.preventDefault(); setBusy(nameForm, true);
        try {
          await api('/api/v1/auth/signup/name', 'POST', { email, display_name: nameForm.elements.display_name.value });
          go(`/verify-otp?purpose=signup&email=${encodeURIComponent(email)}`);
        } catch (error) { toast(error.message, 'error'); setBusy(nameForm, false); }
      });
    }

    const verify = $('[data-auth-form="verify"]');
    if (verify) {
      const email = emailValue();
      const emailField = $('[data-email-field]', verify); if (emailField) emailField.value = email;
      const devOtp = sessionStorage.getItem('tottho_dev_otp');
      if (devOtp) {
        const note = $('[data-dev-otp]');
        if (note) note.textContent = `Local development OTP: ${devOtp}`;
      }
      verify.addEventListener('submit', async event => {
        event.preventDefault(); setBusy(verify, true);
        try {
          const result = await api('/api/v1/auth/signup/verify', 'POST', { email: verify.elements.email.value || email, otp: verify.elements.otp.value });
          sessionStorage.removeItem('tottho_pending_email'); sessionStorage.removeItem('tottho_dev_otp');
          toast(result.message || 'অ্যাকাউন্ট তৈরি হয়েছে।'); go(result.data.next || '/');
        } catch (error) { toast(error.message, 'error'); setBusy(verify, false); }
      });
      $('[data-resend-otp]')?.addEventListener('click', async () => {
        try {
          const result = await api('/api/v1/auth/signup/resend', 'POST', { email });
          if (result.data.dev_otp) {
            sessionStorage.setItem('tottho_dev_otp', result.data.dev_otp);
            const note = $('[data-dev-otp]'); if (note) note.textContent = `Local development OTP: ${result.data.dev_otp}`;
          }
          toast(result.message || 'OTP পাঠানো হয়েছে।');
        } catch (error) { toast(error.message, 'error'); }
      });
    }

    const login = $('[data-auth-form="login"]');
    if (login) {
      let factorChallenge = false;
      login.addEventListener('submit', async event => {
        event.preventDefault(); setBusy(login, true);
        try {
          let result;
          if (!factorChallenge) {
            result = await api('/api/v1/auth/login', 'POST', formObject(login));
            if (result.data?.requires_security_factors) {
              factorChallenge = true;
              let panel = $('[data-admin-factor-panel]', login);
              if (!panel) {
                panel = document.createElement('section'); panel.dataset.adminFactorPanel = ''; panel.className = 'admin-factor-login-panel';
                const heading = document.createElement('h3'); heading.textContent = 'Admin অতিরিক্ত Security যাচাই'; panel.appendChild(heading);
                const note = document.createElement('p'); note.className = 'muted'; note.textContent = 'Admin Security পেজে তৈরি করা প্রতিটি গোপন Value লিখুন।'; panel.appendChild(note);
                (result.data.factor_fields || []).forEach(field => {
                  const label = document.createElement('label'); label.textContent = field.label;
                  const input = document.createElement('input'); input.type = 'password'; input.autocomplete = 'off'; input.required = true; input.dataset.factorId = String(field.id);
                  label.appendChild(input); panel.appendChild(label);
                });
                const submit = $('button[type="submit"]', login); login.insertBefore(panel, submit || null);
              }
              toast(result.message || 'অতিরিক্ত Security Value দিন।'); setBusy(login, false); return;
            }
          } else {
            const values = {};
            $$('[data-factor-id]', login).forEach(input => { values[input.dataset.factorId] = input.value; });
            result = await api('/api/v1/auth/login/admin-factors', 'POST', { values });
          }
          toast(result.message || 'লগইন সফল।');
          const requested = new URLSearchParams(window.location.search).get('next');
          go(requested || result.data.next || '/');
        } catch (error) { toast(error.message, 'error'); setBusy(login, false); }
      });
    }

    const forgot = $('[data-auth-form="forgot"]');
    if (forgot) forgot.addEventListener('submit', async event => {
      event.preventDefault(); setBusy(forgot, true);
      try {
        const result = await api('/api/v1/auth/password/forgot', 'POST', formObject(forgot));
        const email = forgot.elements.email.value;
        sessionStorage.setItem('tottho_reset_email', email);
        if (result.data.dev_otp) sessionStorage.setItem('tottho_reset_otp', result.data.dev_otp);
        go(`/reset-password?email=${encodeURIComponent(email)}`);
      } catch (error) { toast(error.message, 'error'); setBusy(forgot, false); }
    });

    const reset = $('[data-auth-form="reset"]');
    if (reset) {
      const field = $('[data-email-field]', reset); if (field) field.value = emailValue() || sessionStorage.getItem('tottho_reset_email') || '';
      const resetOtp = sessionStorage.getItem('tottho_reset_otp');
      const resetOtpNote = $('[data-reset-dev-otp]');
      if (resetOtp && resetOtpNote) resetOtpNote.textContent = `Local development OTP: ${resetOtp}`;
      reset.addEventListener('submit', async event => {
        event.preventDefault(); setBusy(reset, true);
        try {
          const result = await api('/api/v1/auth/password/reset', 'POST', formObject(reset));
          sessionStorage.removeItem('tottho_reset_email'); sessionStorage.removeItem('tottho_reset_otp');
          toast(result.message || 'পাসওয়ার্ড আপডেট হয়েছে।'); go('/login');
        } catch (error) { toast(error.message, 'error'); setBusy(reset, false); }
      });
    }
  }

  function initGenericForms() {
    $$('form[data-api-form]').forEach(form => {
      form.addEventListener('submit', async event => {
        event.preventDefault();
        if (form.dataset.busy === '1') return;
        const endpoint = form.dataset.endpoint;
        const method = (form.dataset.method || 'POST').toUpperCase();
        const payload = formObject(form);
        if (payload.article_ids && typeof payload.article_ids === 'string') {
          payload.article_ids = payload.article_ids.split(',').map(x => Number(x.trim())).filter(Number.isFinite).slice(0, 3);
        }
        setBusy(form, true);
        try {
          const result = await api(endpoint, method, payload);
          toast(result.message || 'সংরক্ষণ হয়েছে।');
          if (result.data?.url) {
            const link = document.createElement('a'); link.href = result.data.url; link.className = 'text-link'; link.textContent = 'প্রকাশিত পেজ খুলুন →'; form.appendChild(link);
          }
          if (result.data?.next) go(result.data.next);
          else { form.dataset.busy = '0'; setBusy(form, false); }
        } catch (error) { toast(error.message, 'error'); setBusy(form, false); }
      });
    });
  }

  function initArticleEditor() {
    const form = $('[data-article-editor]');
    if (!form) return;
    const editor = $('[data-rich-editor]', form);
    const hidden = $('[data-editor-hidden]', form);
    const save = async publish => {
      const title = form.elements.title.value.trim();
      if (!title) { toast('আর্টিকেলের শিরোনাম লিখুন।', 'error'); form.elements.title.focus(); return; }
      hidden.value = editor.innerHTML;
      const id = form.dataset.articleId;
      const isStaff = document.body.dataset.isStaff === '1';
      const payload = {
        title,
        excerpt: form.elements.excerpt.value,
        body_html: hidden.value,
        category_id: form.elements.category_id?.value || null,
        cover_media_id: form.elements.cover_media_id?.value || null,
        publish,
        status: publish ? 'published' : 'draft'
      };
      setBusy(form, true);
      try {
        const result = id
          ? await api(isStaff ? `/api/v1/admin/articles/${id}/full` : (document.body.dataset.pageGroup === 'admin' ? `/api/v1/admin/articles/${id}/full` : `/api/v1/articles/${id}`), 'PATCH', payload)
          : await api((isStaff || document.body.dataset.pageGroup === 'admin') ? '/api/v1/admin/articles/full' : '/api/v1/articles', 'POST', payload);
        toast(result.message || (publish ? 'প্রকাশ হয়েছে।' : 'ড্রাফট সংরক্ষণ হয়েছে।'));
        if (publish && result.data.url) go(result.data.url);
        else if (!id && result.data.id) go(`${window.location.pathname}?article_id=${result.data.id}`);
        else setBusy(form, false);
      } catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    };
    form.addEventListener('submit', event => { event.preventDefault(); save(true); });
    $('[data-save-draft]', form)?.addEventListener('click', () => save(false));
    $$('[data-format]', form).forEach(button => button.addEventListener('click', () => {
      editor.focus();
      const value = button.dataset.format;
      if (value === 'h2') document.execCommand('formatBlock', false, 'h2');
      else if (value === 'h3') document.execCommand('formatBlock', false, 'h3');
      else document.execCommand(value, false, null);
    }));
    $('[data-insert-link]', form)?.addEventListener('click', () => {
      const href = window.prompt('লিংক URL দিন (https:// অথবা / দিয়ে শুরু)');
      if (!href) return;
      if (!href.startsWith('/') && !/^https?:\/\//i.test(href)) { toast('নিরাপদ URL দিন।', 'error'); return; }
      editor.focus(); document.execCommand('createLink', false, href);
    });
    $('[data-insert-paragraph]', form)?.addEventListener('click', () => {
      editor.focus();
      document.execCommand('insertHTML', false, '<p><br></p>');
      const paragraphs = $$('p', editor); paragraphs[paragraphs.length - 1]?.scrollIntoView({behavior:'smooth',block:'center'});
    });
    const coverUpload = $('[data-cover-image]', form);
    coverUpload?.addEventListener('change', async () => {
      const file = coverUpload.files?.[0]; if (!file) return;
      const fd = new FormData(); fd.append('file', file); fd.append('purpose', 'articles');
      try {
        const result = await api('/api/v1/media/upload', 'POST', fd, true);
        const hiddenCover = form.elements.cover_media_id;
        if (hiddenCover) hiddenCover.value = result.data.id;
        const preview = $('[data-cover-preview]', form);
        if (preview) preview.innerHTML = `<img src="${result.data.url}" alt="কভার ছবির প্রিভিউ">`;
        toast('কভার ছবি আপলোড হয়েছে।');
      } catch (error) { toast(error.message, 'error'); }
      coverUpload.value = '';
    });
    const upload = $('[data-editor-image]', form);
    upload?.addEventListener('change', async () => {
      const file = upload.files?.[0]; if (!file) return;
      const fd = new FormData(); fd.append('file', file); fd.append('purpose', 'articles');
      try {
        const result = await api('/api/v1/media/upload', 'POST', fd, true);
        editor.focus(); document.execCommand('insertHTML', false, `<p><img src="${result.data.url}" alt="${file.name.replace(/[<>"']/g, '')}"></p>`);
        toast('ছবি যুক্ত হয়েছে।');
      } catch (error) { toast(error.message, 'error'); }
      upload.value = '';
    });
    editor?.addEventListener('paste', async event => {
      const files = [...(event.clipboardData?.items || [])].filter(item => item.type.startsWith('image/'));
      if (!files.length) return;
      event.preventDefault();
      const file = files[0].getAsFile(); if (!file) return;
      const fd = new FormData(); fd.append('file', file, 'pasted-image.png'); fd.append('purpose', 'articles');
      try {
        const result = await api('/api/v1/media/upload', 'POST', fd, true);
        document.execCommand('insertHTML', false, `<p><img src="${result.data.url}" alt="Pasted image"></p>`);
        toast('পেস্ট করা ছবি যুক্ত হয়েছে।');
      } catch (error) { toast(error.message, 'error'); }
    });
  }

  function initAdminConfigForms() {
    const adminBase = document.body.dataset.adminBasePath || "";
    $('[data-bootstrap-admin]')?.addEventListener('submit', async event => {
      event.preventDefault(); const form=event.currentTarget; setBusy(form,true);
      try { const result=await api('/api/v1/bootstrap/admin','POST',formObject(form)); toast(result.message); go(result.data.next || adminBase); }
      catch(error){toast(error.message,'error');setBusy(form,false);}
    });
    $$('[data-runtime-config]').forEach(form=>form.addEventListener('submit',async event=>{
      event.preventDefault(); const payload=formObject(form); const named={};
      $$('[data-api-secret-row]',form).forEach(row=>{const name=$('[data-api-secret-name]',row)?.value?.trim();const value=$('[data-api-secret-value]',row)?.value||'';if(name&&value)named[name]=value;});
      if(Object.keys(named).length)payload.NAMED_API_SECRETS=named;
      setBusy(form,true);
      try{const result=await api('/api/v1/admin/runtime-config','PUT',payload);toast(result.message);form.querySelectorAll('input[type=password]').forEach(x=>x.value='');setBusy(form,false);}
      catch(error){toast(error.message,'error');setBusy(form,false);}
    }));
    $$('[data-admin-account]').forEach(form=>form.addEventListener('submit',async event=>{
      event.preventDefault();const payload=formObject(form);setBusy(form,true);
      try{const result=await api('/api/v1/admin/account','PATCH',payload);toast(result.message);if(result.data?.reauth)go('/login');else window.location.reload();}
      catch(error){toast(error.message,'error');setBusy(form,false);}
    }));
    $('[data-rotate-app-secret]')?.addEventListener('click',async()=>{
      if(!window.confirm('Internal Secret Key Rotate করবেন? এতে বর্তমান Browser Session বদলে যেতে পারে। Server Restart করে আবার Admin Login করতে হবে।'))return;
      try{const result=await api('/api/v1/admin/security/rotate-secret','POST',{});toast(result.message);window.alert(result.message+'\n\nServer বন্ধ করে আবার চালু করুন।');}
      catch(error){toast(error.message,'error');}
    });
    $('[data-add-api-secret]')?.addEventListener('click',()=>{
      const list=$('[data-api-secret-list]');if(!list)return;const row=document.createElement('div');row.className='footer-link-row';row.dataset.apiSecretRow='';
      row.innerHTML='<input data-api-secret-name placeholder="যেমন MAPS_API_KEY"><input data-api-secret-value type="password" placeholder="API Secret"><button type="button" class="button button-danger button-small" data-remove-api-secret>×</button>';list.appendChild(row);
    });
    document.addEventListener('click',async event=>{
      const remove=event.target.closest('[data-remove-api-secret]');if(remove){remove.closest('[data-api-secret-row]')?.remove();return;}
      const del=event.target.closest('[data-delete-api-secret]');if(del){if(!confirm('এই API Secret মুছে ফেলবেন?'))return;try{await api('/api/v1/admin/runtime-config','PUT',{DELETE_API_SECRET:del.dataset.deleteApiSecret});toast('Secret মুছে ফেলা হয়েছে।');del.closest('[data-api-secret-row]')?.remove();}catch(error){toast(error.message,'error');}}
    });
  }

  function initLanguagePicker() {
    const changeLanguage = async language => {
      if (!['bn', 'en'].includes(language)) return;
      try {
        await api('/api/v1/language', 'POST', { language });
        window.location.reload();
      } catch (error) { toast(error.message, 'error'); }
    };
    $$('[data-language-switch]').forEach(select => select.addEventListener('change', () => changeLanguage(select.value)));
    $$('[data-set-language]').forEach(button => button.addEventListener('click', () => changeLanguage(button.dataset.setLanguage)));
  }

  function initImageCropping() {
    const modal = $('#imageCropModal');
    const canvas = $('#imageCropCanvas');
    const ctx = canvas?.getContext('2d');
    const ratioSelect = $('#imageCropRatio');
    const zoomInput = $('#imageCropZoom');
    if (!modal || !canvas || !ctx || !ratioSelect || !zoomInput) return;
    let activeInput = null;
    let image = null;
    let imageUrl = '';
    let aspect = 1;
    let stageWidth = 900;
    let stageHeight = 900;
    let zoom = 1;
    let rotation = 0;
    let offsetX = 0;
    let offsetY = 0;
    let dragging = false;
    let lastPointer = null;

    const aspectFor = input => {
      const kind = input?.dataset.cropKind || 'avatar';
      return kind === 'logo' ? 4 : kind === 'banner' ? 3.2 : 1;
    };
    const rotatedSize = () => (Math.abs(rotation % 180) === 90 ? { w: image.height, h: image.width } : { w: image.width, h: image.height });
    const draw = () => {
      if (!image) return;
      const dimensions = rotatedSize();
      const baseScale = Math.max(stageWidth / dimensions.w, stageHeight / dimensions.h);
      const scale = baseScale * zoom;
      const maxX = Math.max(0, (dimensions.w * scale - stageWidth) / 2);
      const maxY = Math.max(0, (dimensions.h * scale - stageHeight) / 2);
      offsetX = Math.max(-maxX, Math.min(maxX, offsetX));
      offsetY = Math.max(-maxY, Math.min(maxY, offsetY));
      ctx.clearRect(0, 0, stageWidth, stageHeight);
      ctx.save();
      ctx.translate(stageWidth / 2 + offsetX, stageHeight / 2 + offsetY);
      ctx.rotate(rotation * Math.PI / 180);
      ctx.drawImage(image, -image.width * scale / 2, -image.height * scale / 2, image.width * scale, image.height * scale);
      ctx.restore();
    };
    const configureStage = nextAspect => {
      aspect = nextAspect;
      stageWidth = 900;
      stageHeight = Math.max(225, Math.round(stageWidth / aspect));
      canvas.width = stageWidth;
      canvas.height = stageHeight;
      canvas.style.aspectRatio = `${stageWidth} / ${stageHeight}`;
      draw();
    };
    const openForInput = input => {
      activeInput = input;
      const file = input.files?.[0];
      if (!file) return;
      if (!file.type.startsWith('image/')) { toast('সঠিক ছবির ফাইল নির্বাচন করুন।', 'error'); input.value = ''; return; }
      if (file.size > 30 * 1024 * 1024) { toast('ছবির আকার ৩০ MB-এর কম হতে হবে।', 'error'); input.value = ''; return; }
      if (imageUrl) URL.revokeObjectURL(imageUrl);
      imageUrl = URL.createObjectURL(file);
      image = new Image();
      image.onload = () => {
        if (image.width * image.height > 40000000) { toast('ছবির রেজোলিউশন অতিরিক্ত বড়।', 'error'); modal.hidden = true; input.value = ''; return; }
        const preset = aspectFor(input);
        ratioSelect.value = String(preset);
        zoom = 1; rotation = 0; offsetX = 0; offsetY = 0; zoomInput.value = '1';
        configureStage(preset);
        modal.hidden = false;
      };
      image.onerror = () => { toast('ছবিটি খোলা যায়নি। অন্য ছবি নির্বাচন করুন।', 'error'); input.value = ''; };
      image.src = imageUrl;
    };
    const close = () => {
      modal.hidden = true;
      if (activeInput) activeInput.value = '';
      activeInput = null; image = null;
      if (imageUrl) URL.revokeObjectURL(imageUrl);
      imageUrl = '';
    };
    $$('[data-image-crop]').forEach(input => input.addEventListener('change', () => openForInput(input)));
    document.addEventListener('click', event => {
      const trigger = event.target.closest('[data-open-crop]');
      if (trigger) {
        event.preventDefault(); event.stopPropagation();
        const container = trigger.closest('.image-upload-field, .brand-image-field > div, label') || trigger.parentElement;
        const input = container?.querySelector('input[data-image-crop]');
        if (input) input.click();
      }
      if (event.target.closest('[data-crop-cancel]')) close();
    });
    ratioSelect.addEventListener('change', () => {
      const value = ratioSelect.value;
      const preset = value === 'auto' ? aspectFor(activeInput) : Number(value);
      if (Number.isFinite(preset) && preset > 0) { zoom = 1; zoomInput.value = '1'; offsetX = 0; offsetY = 0; configureStage(preset); }
    });
    zoomInput.addEventListener('input', () => { zoom = Number(zoomInput.value) || 1; draw(); });
    $('[data-crop-rotate-left]')?.addEventListener('click', () => { rotation = (rotation - 90 + 360) % 360; draw(); });
    $('[data-crop-rotate-right]')?.addEventListener('click', () => { rotation = (rotation + 90) % 360; draw(); });
    canvas.addEventListener('pointerdown', event => { if (!image) return; dragging = true; lastPointer = { x: event.clientX, y: event.clientY }; canvas.setPointerCapture(event.pointerId); });
    canvas.addEventListener('pointermove', event => {
      if (!dragging || !lastPointer) return;
      const scaleX = stageWidth / Math.max(1, canvas.clientWidth);
      const scaleY = stageHeight / Math.max(1, canvas.clientHeight);
      offsetX += (event.clientX - lastPointer.x) * scaleX;
      offsetY += (event.clientY - lastPointer.y) * scaleY;
      lastPointer = { x: event.clientX, y: event.clientY };
      draw();
    });
    const stopDrag = () => { dragging = false; lastPointer = null; };
    canvas.addEventListener('pointerup', stopDrag); canvas.addEventListener('pointercancel', stopDrag); canvas.addEventListener('lostpointercapture', stopDrag);
    $('[data-crop-apply]')?.addEventListener('click', async buttonEvent => {
      if (!image || !activeInput) return;
      const applyButton = buttonEvent.currentTarget;
      applyButton.disabled = true;
      try {
        const outputWidth = 1600;
        const outputHeight = Math.round(outputWidth / aspect);
        const output = document.createElement('canvas'); output.width = outputWidth; output.height = outputHeight;
        const outCtx = output.getContext('2d');
        const dimensions = rotatedSize();
        const baseScale = Math.max(stageWidth / dimensions.w, stageHeight / dimensions.h);
        const scale = baseScale * zoom * (outputWidth / stageWidth);
        outCtx.translate(outputWidth / 2 + offsetX * (outputWidth / stageWidth), outputHeight / 2 + offsetY * (outputWidth / stageWidth));
        outCtx.rotate(rotation * Math.PI / 180);
        outCtx.drawImage(image, -image.width * scale / 2, -image.height * scale / 2, image.width * scale, image.height * scale);
        // Keep transparent PNG only for the site logo; compressed JPEG keeps
        // profile photos and wide banners comfortably below the upload limit.
        const keepTransparency = activeInput.dataset.cropKind === 'logo';
        const exportType = keepTransparency ? 'image/png' : 'image/jpeg';
        const exportExtension = keepTransparency ? 'png' : 'jpg';
        const blob = await new Promise(resolve => output.toBlob(resolve, exportType, 0.9));
        if (!blob) throw new Error('ক্রপ করা ছবিটি তৈরি করা যায়নি।');
        const formData = new FormData(); formData.append('file', blob, `cropped-image.${exportExtension}`);
        const form = activeInput.closest('form');
        const purpose = form?.dataset.endpoint === '/api/v1/admin/settings' ? 'site' : 'profiles';
        formData.append('purpose', purpose);
        const result = await api('/api/v1/media/upload', 'POST', formData, true);
        const hiddenName = activeInput.dataset.cropHidden;
        const hidden = form?.querySelector(`input[name="${CSS.escape(hiddenName || '')}"]`);
        if (hidden) hidden.value = result.data.id;
        const previewSelector = activeInput.dataset.cropPreview;
        const preview = previewSelector ? form?.querySelector(previewSelector) : null;
        if (preview) preview.innerHTML = `<img src="${escapeHTML(result.data.url)}" alt="Crop preview">`;
        toast('ক্রপ করা ছবি আপলোড হয়েছে। পরিবর্তন সংরক্ষণ করুন।');
        modal.hidden = true;
        activeInput.value = '';
        activeInput = null; image = null;
        if (imageUrl) URL.revokeObjectURL(imageUrl);
        imageUrl = '';
      } catch (error) { toast(error.message, 'error'); }
      finally { applyButton.disabled = false; }
    });
  }

  function initInfiniteFeeds() {
    const feeds = $$('[data-infinite-feed]');
    if (!feeds.length || !('IntersectionObserver' in window)) return;
    feeds.forEach(wrapper => {
      const list = $('[data-feed-list]', wrapper);
      const sentinel = $('[data-feed-sentinel]', wrapper);
      if (!list || !sentinel) return;
      let offset = $$('.article-card, .video-card', list).length;
      let loading = false;
      let done = false;
      const loadMore = async () => {
        if (loading || done) return;
        loading = true; wrapper.classList.add('feed-loading');
        const params = new URLSearchParams({ kind: wrapper.dataset.feedKind || 'articles', offset: String(offset), limit: '8', sort: wrapper.dataset.feedSort || 'newest' });
        if (wrapper.dataset.feedCategory) params.set('category_id', wrapper.dataset.feedCategory);
        if (wrapper.dataset.feedAuthor) params.set('author_id', wrapper.dataset.feedAuthor);
        if (wrapper.dataset.feedQuery) params.set('q', wrapper.dataset.feedQuery);
        try {
          const result = await api(`/api/v1/feed?${params.toString()}`);
          const data = result.data || {};
          if (data.html) {
            $('.empty-state', list)?.remove();
            list.insertAdjacentHTML('beforeend', data.html);
            offset = Number(data.next_offset || offset + Number(data.count || 0));
          }
          if (!data.has_more || !data.count) { done = true; observer.unobserve(sentinel); sentinel.remove(); }
        } catch (error) {
          sentinel.textContent = 'কনটেন্ট লোড হয়নি। নিচে স্ক্রল করলে আবার চেষ্টা হবে।';
          console.warn('Feed loading failed:', error);
        } finally { loading = false; wrapper.classList.remove('feed-loading'); }
      };
      const observer = new IntersectionObserver(entries => { if (entries.some(entry => entry.isIntersecting)) loadMore(); }, { rootMargin: '700px 0px' });
      observer.observe(sentinel);
    });
  }

  function socialPlatformFromUrl(value) {
    let host = '';
    try { host = new URL(value.includes('://') ? value : `https://${value}`).hostname.toLowerCase().replace(/^www\./, ''); } catch { return 'website'; }
    const matches = {
      youtube: ['youtube.com','youtu.be','youtube-nocookie.com'], facebook: ['facebook.com','fb.com','fb.watch'],
      instagram: ['instagram.com'], tiktok: ['tiktok.com'], x: ['x.com','twitter.com'], linkedin: ['linkedin.com'],
      telegram: ['t.me','telegram.me','telegram.org'], whatsapp: ['wa.me','whatsapp.com'], pinterest: ['pinterest.com','pin.it'],
      github: ['github.com'], discord: ['discord.com','discord.gg']
    };
    for (const [platform, domains] of Object.entries(matches)) if (domains.some(domain => host === domain || host.endsWith(`.${domain}`))) return platform;
    return 'website';
  }

  function initSocialAutoIcons() {
    const update = row => {
      const url = $('[data-social-url]', row)?.value || '';
      const preview = $('[data-social-platform]', row);
      if (preview) preview.textContent = socialPlatformFromUrl(url);
    };
    $$('[data-social-row]').forEach(row => update(row));
    $('[data-footer-socials]')?.addEventListener('input', event => {
      if (event.target.matches('[data-social-url]')) update(event.target.closest('[data-social-row]'));
    });
  }

  function initCreatorAnalytics(){
    const chart=$('[data-creator-chart]');if(!chart)return;
    const range=$('[data-analytics-range]');const type=$('[data-analytics-type]');
    const draw=async()=>{
      chart.innerHTML='<p class="muted">ডেটা লোড হচ্ছে…</p>';
      try{const result=await api(`/api/v1/creator/analytics?range=${encodeURIComponent(range?.value||'7d')}&type=${encodeURIComponent(type?.value||'all')}`);const points=result.data.points||[];const max=Math.max(1,...points.map(p=>Number(p.value)||0));
        if(!points.length){chart.innerHTML='<p class="muted">এই সময়সীমায় কোনো ভিউ ডেটা নেই।</p>';return;}
        const width=900,height=260,pad=36,innerW=width-pad*2,innerH=height-pad*2;const coords=points.map((p,i)=>({x:pad+(points.length===1?innerW/2:i*innerW/(points.length-1)),y:pad+innerH-(Number(p.value)||0)/max*innerH,label:p.label,value:p.value}));
        const line=coords.map((p,i)=>(i?'L':'M')+p.x.toFixed(1)+' '+p.y.toFixed(1)).join(' ');const circles=coords.map(p=>`<circle cx="${p.x}" cy="${p.y}" r="4" fill="#087cf0"><title>${escapeHTML(p.label)}: ${p.value}</title></circle>`).join('');
        chart.innerHTML=`<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="ভিউ অ্যানালিটিক্স গ্রাফ"><path d="M${pad} ${pad+innerH}H${width-pad}" stroke="#cbd5e1" fill="none"/><path d="${line}" stroke="#087cf0" stroke-width="4" fill="none" stroke-linecap="round" stroke-linejoin="round"/>${circles}<text x="${pad}" y="${height-8}" fill="#64748b" font-size="12">${escapeHTML(coords[0].label)}</text><text x="${width-pad}" y="${height-8}" fill="#64748b" font-size="12" text-anchor="end">${escapeHTML(coords.at(-1).label)}</text><text x="${pad}" y="18" fill="#334155" font-size="13">সর্বোচ্চ: ${max}</text></svg><div class="chart-summary">${points.reduce((a,p)=>a+(Number(p.value)||0),0)} views in selected range</div>`;
        const total=$('[data-analytics-total]');if(total)total.textContent=result.data.total;
      }catch(error){chart.innerHTML=`<p class="muted">অ্যানালিটিক্স লোড হয়নি: ${escapeHTML(error.message)}</p>`;}
    };
    range?.addEventListener('change',draw);type?.addEventListener('change',draw);
    $$('[data-metric]').forEach(button=>button.addEventListener('click',()=>{if(type){type.value=button.dataset.metric==='article'?'article':button.dataset.metric==='video'?'video':'all';draw();}}));draw();
  }

  function initNavigation() {
    $('[data-open-drawer]')?.addEventListener('click', () => {
      const workspace = $('.workspace-shell');
      if (workspace) workspace.classList.add('drawer-open');
      else $('#publicMobileDrawer')?.classList.add('open');
    });
    $$('[data-close-drawer]').forEach(button => button.addEventListener('click', () => {
      $('.workspace-shell')?.classList.remove('drawer-open');
      $('#publicMobileDrawer')?.classList.remove('open');
    }));
    $('[data-profile-menu]')?.addEventListener('click', event => {
      const wrap = event.currentTarget.closest('.profile-menu-wrap');
      const open = wrap.classList.toggle('open');
      event.currentTarget.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    document.addEventListener('click', event => {
      const wrap = $('.profile-menu-wrap');
      if (wrap && !wrap.contains(event.target)) wrap.classList.remove('open');
    });
    $$('[data-logout]').forEach(button => button.addEventListener('click', async () => {
      try { await api('/api/v1/auth/logout', 'POST', {}); go('/'); }
      catch (error) { toast(error.message, 'error'); }
    }));
  }

  function initSlider() {
    const slider = $('[data-slider]'); if (!slider) return;
    const slides = $$('.hero-slide', slider); if (slides.length <= 1) return;
    let index = 0;
    const count = $('[data-slide-count]', slider);
    const show = next => {
      index = (next + slides.length) % slides.length;
      slides.forEach((slide, i) => slide.classList.toggle('active', i === index));
      if (count) count.textContent = `${String(index + 1).padStart(2, '0')} / ${String(slides.length).padStart(2, '0')}`;
    };
    $('[data-slide-next]', slider)?.addEventListener('click', () => show(index + 1));
    $('[data-slide-prev]', slider)?.addEventListener('click', () => show(index - 1));
    if (slider.dataset.autoplay !== '0') {
      const interval = Math.max(2000, Number(slider.dataset.interval || 5000));
      let timer = window.setInterval(() => show(index + 1), interval);
      slider.addEventListener('mouseenter', () => window.clearInterval(timer));
      slider.addEventListener('mouseleave', () => { timer = window.setInterval(() => show(index + 1), interval); });
    }
  }

  function initFilters() {
    $('[data-open-filter]')?.addEventListener('click', () => $('[data-filter-sheet]')?.classList.add('open'));
    $('[data-close-filter]')?.addEventListener('click', () => $('[data-filter-sheet]')?.classList.remove('open'));
  }

  function initUserActions() {
    $$('[data-save-article]').forEach(button => button.addEventListener('click', async () => {
      try { const result = await api(`/api/v1/articles/${button.dataset.saveArticle}/save`, 'POST', {}); toast(result.message); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-share-url]').forEach(button => button.addEventListener('click', async () => {
      const url = button.dataset.shareUrl || window.location.href;
      try {
        if (navigator.share) await navigator.share({ title: document.title, url });
        else { await navigator.clipboard.writeText(url); toast('লিংক কপি হয়েছে।'); }
      } catch (error) { if (error.name !== 'AbortError') toast('শেয়ার করা যায়নি।', 'error'); }
    }));
    $$('[data-follow-creator]').forEach(button => button.addEventListener('click', async () => {
      const id = button.dataset.followCreator;
      try { const result = await api(`/api/v1/creators/${id}/follow`, 'POST', {}); toast(result.message); button.textContent = 'Following'; }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-download-article]').forEach(button => button.addEventListener('click', () => {
      const article = $('.article-detail-main');
      if (!article) return;
      const title = $('.article-title', article)?.textContent || 'TOTTHO Article';
      const content = $('.article-rich-content', article)?.innerHTML || '';
      const saved = JSON.parse(localStorage.getItem('tottho_offline_articles') || '[]');
      const id = button.dataset.downloadArticle;
      const record = { id, title, content, url: window.location.pathname, savedAt: new Date().toISOString() };
      const without = saved.filter(x => x.id !== id);
      without.unshift(record);
      localStorage.setItem('tottho_offline_articles', JSON.stringify(without.slice(0, 25)));
      toast('এই ডিভাইসে অফলাইনে সংরক্ষণ হয়েছে।');
    }));
    const offlineList = $('[data-offline-list]');
    if (offlineList) {
      const items = JSON.parse(localStorage.getItem('tottho_offline_articles') || '[]');
      if (items.length) {
        offlineList.innerHTML = items.map(item => `<article class="surface-card offline-item"><h3>${escapeHTML(item.title)}</h3><small>${new Date(item.savedAt).toLocaleString()}</small><div>${item.content}</div><a href="${item.url}">মূল লেখা খুলুন</a><button type="button" class="button button-ghost" data-remove-offline="${escapeHTML(item.id)}">মুছুন</button></article>`).join('');
        $$('[data-remove-offline]').forEach(button => button.addEventListener('click', () => {
          const rest = items.filter(item => item.id !== button.dataset.removeOffline);
          localStorage.setItem('tottho_offline_articles', JSON.stringify(rest)); window.location.reload();
        }));
      }
    }
  }

  function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, char => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[char]));
  }


  function initProfileForms() {
    $$('[data-profile-editor]').forEach(form => form.addEventListener('submit', async event => {
      event.preventDefault(); const payload = formObject(form); setBusy(form, true);
      try { const result = await api('/api/v1/me/profile', 'PATCH', payload); toast(result.message || 'Profile আপডেট হয়েছে।'); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    }));
    $$('[data-target-user-form]').forEach(form => form.addEventListener('submit', async event => {
      event.preventDefault(); const payload=formObject(form); const id=form.dataset.userId; setBusy(form,true);
      try { const result=await api(`/api/v1/admin/users/${id}/full`,'PATCH',payload); toast(result.message || 'Account আপডেট হয়েছে।'); window.location.reload(); }
      catch(error){ toast(error.message,'error'); setBusy(form,false); }
    }));
  }

  function initAdminActions() {
    $$('[data-user-status]').forEach(button => button.addEventListener('click', async () => {
      const id = button.dataset.userStatus; const status = button.dataset.status;
      if (!window.confirm(status === 'suspended' ? 'এই ব্যবহারকারীকে Suspend করবেন?' : 'ব্যবহারকারীকে সক্রিয় করবেন?')) return;
      try { const result = await api(`/api/v1/admin/users/${id}`, 'PATCH', { status }); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-hide-comment]').forEach(button => button.addEventListener('click', async () => {
      if (!window.confirm('এই কমেন্টটি লুকাবেন?')) return;
      try { const result = await api(`/api/v1/admin/comments/${button.dataset.hideComment}/hide`, 'POST', {}); toast(result.message); button.closest('.admin-record')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-save-user-role]').forEach(button => button.addEventListener('click', async () => {
      const role = $('[data-user-role-select]')?.value;
      if (!role) return;
      try { const result = await api(`/api/v1/admin/users/${button.dataset.saveUserRole}`, 'PATCH', {role}); toast(result.message); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-user-delete]').forEach(button => button.addEventListener('click', async () => {
      if (!window.confirm('এই ব্যবহারকারীকে soft-delete করবেন? তার লগইন বন্ধ হবে।')) return;
      try { const result = await api(`/api/v1/admin/users/${button.dataset.userDelete}`, 'DELETE'); toast(result.message); button.closest('.admin-record')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-archive-article]').forEach(button => button.addEventListener('click', async () => {
      if (!window.confirm('এই আর্টিকেলটি Archive করবেন?')) return;
      try { const result = await api(`/api/v1/articles/${button.dataset.archiveArticle}/archive`, 'POST', {}); toast(result.message); button.closest('.list-row')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-article-delete]').forEach(button => button.addEventListener('click', async () => {
      if (!window.confirm('এই আর্টিকেল স্থায়ীভাবে মুছে ফেলবেন?')) return;
      try { const result = await api(`/api/v1/admin/articles/${button.dataset.articleDelete}`, 'DELETE'); toast(result.message); button.closest('.admin-record')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-article-status]').forEach(button => button.addEventListener('click', async () => {
      try { const result = await api(`/api/v1/admin/articles/${button.dataset.articleStatus}/status`, 'PATCH', {status:button.dataset.status}); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-video-delete]').forEach(button => button.addEventListener('click', async () => {
      if (!window.confirm('এই ভিডিওটি মুছে ফেলবেন?')) return;
      try { const result = await api(`/api/v1/admin/videos/${button.dataset.videoDelete}`, 'DELETE'); toast(result.message); button.closest('.admin-record')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-report-status]').forEach(button => button.addEventListener('click', async () => {
      try { const result = await api(`/api/v1/admin/reports/${button.dataset.reportStatus}`, 'PATCH', {status:button.dataset.status}); toast(result.message); button.closest('.admin-record')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $('[data-create-backup]')?.addEventListener('click', async () => {
      try { const result = await api('/api/v1/admin/backups', 'POST', {}); toast(`${result.message} ${result.data.name}`); }
      catch (error) { toast(error.message, 'error'); }
    });
    $('[data-rebuild-sitemap]')?.addEventListener('click', async () => {
      try { const result = await api('/api/v1/admin/sitemap/rebuild', 'POST', {}); toast(result.message); }
      catch (error) { toast(error.message, 'error'); }
    });
    $('[data-category-form]')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget;
      const payload = formObject(form); const id = form.dataset.categoryId;
      try {
        const result = id ? await api(`/api/v1/admin/categories/${id}`, 'PATCH', payload) : await api('/api/v1/admin/categories', 'POST', payload);
        toast(result.message);
        const destination = document.body.dataset.isStaff === '1' ? '/staff/page/63' : `${document.body.dataset.adminBasePath}/categories`;
        go(destination);
      } catch (error) { toast(error.message, 'error'); }
    });
    $$('[data-user-edit]').forEach(button=>button.addEventListener('click',async()=>{
      const id=button.dataset.userEdit;const display_name=prompt('নাম',button.dataset.name||'');if(display_name===null)return;
      const username=prompt('Username (@ ছাড়া)',button.dataset.username||'');if(username===null)return;
      const email=prompt('Email',button.dataset.email||'');if(email===null)return;
      const bio=prompt('Bio / পরিচিতি',button.dataset.bio||'');if(bio===null)return;
      const role=prompt('Role: reader / creator / moderator / admin',button.dataset.role||'reader');if(role===null)return;
      const new_password=prompt('নতুন Password দিতে চাইলে লিখুন (না চাইলে খালি রাখুন)','');if(new_password===null)return;
      try{const result=await api(`/api/v1/admin/users/${id}/full`,'PATCH',{display_name,username,email,bio,role,new_password});toast(result.message);window.location.reload();}
      catch(error){toast(error.message,'error');}
    }));
    $$('[data-category-edit]').forEach(button=>button.addEventListener('click',()=>{
      try{
        const item=JSON.parse(button.dataset.categoryEdit);
        const destination = document.body.dataset.isStaff === '1' ? `/staff/page/64?category_id=${item.id}` : `${document.body.dataset.adminBasePath}/category-editor?category_id=${item.id}`;
        go(destination);
      }catch(error){toast('ক্যাটাগরির তথ্য পড়া যায়নি।','error');}
    }));
    $$('[data-category-delete]').forEach(button=>button.addEventListener('click',async()=>{
      if(!confirm('এই Category এবং তার Article সম্পর্ক স্থায়ীভাবে মুছে ফেলবেন?'))return;
      try{const result=await api(`/api/v1/admin/categories/${button.dataset.categoryDelete}/permanent`,'DELETE');toast(result.message);button.closest('.admin-record')?.remove();}catch(error){toast(error.message,'error');}
    }));
    $$('[data-tag-edit]').forEach(button=>button.addEventListener('click',async()=>{
      const name=prompt('Tag-এর নতুন নাম লিখুন',button.dataset.tagName||'');if(name===null||!name.trim())return;
      try{const result=await api(`/api/v1/admin/tags/${button.dataset.tagEdit}`,'PATCH',{name});toast(result.message);window.location.reload();}catch(error){toast(error.message,'error');}
    }));
    $$('[data-tag-delete]').forEach(button=>button.addEventListener('click',async()=>{
      if(!confirm('এই Tag মুছে ফেলবেন?'))return;
      try{const result=await api(`/api/v1/admin/tags/${button.dataset.tagDelete}`,'DELETE');toast(result.message);button.closest('.tag-chip')?.remove();}catch(error){toast(error.message,'error');}
    }));
    $$('[data-video-edit]').forEach(button=>button.addEventListener('click',async()=>{
      const id=button.dataset.videoEdit;const title=prompt('ভিডিওর শিরোনাম',button.dataset.title||'');if(title===null)return;
      const source_url=prompt('ভিডিও URL',button.dataset.url||'');if(source_url===null)return;
      const description=prompt('বিবরণ',button.dataset.description||'');if(description===null)return;
      const status=prompt('Status: draft / pending / published / archived / rejected',button.dataset.status||'published');if(status===null)return;
      try{const result=await api(`/api/v1/admin/videos/${id}`,'PATCH',{title,source_url,description,status});toast(result.message);window.location.reload();}catch(error){toast(error.message,'error');}
    }));
    $$('[data-media-delete]').forEach(button=>button.addEventListener('click',async()=>{
      if(!confirm('এই Media file স্থায়ীভাবে মুছে ফেলবেন?'))return;
      try{const result=await api(`/api/v1/admin/media/${button.dataset.mediaDelete}`,'DELETE');toast(result.message);button.closest('.media-item')?.remove();}catch(error){toast(error.message,'error');}
    }));
    $$('[data-comment-delete]').forEach(button=>button.addEventListener('click',async()=>{
      if(!confirm('এই Comment স্থায়ীভাবে মুছে ফেলবেন?'))return;
      try{const result=await api(`/api/v1/admin/comments/${button.dataset.commentDelete}`,'DELETE');toast(result.message);button.closest('.admin-record')?.remove();}catch(error){toast(error.message,'error');}
    }));
    $$('[data-static-page-form]').forEach(form=>form.addEventListener('submit',async event=>{
      event.preventDefault();setBusy(form,true);
      try{const result=await api(`/api/v1/admin/static-pages/${form.dataset.pageId}`,'PUT',formObject(form));toast(result.message);setBusy(form,false);}
      catch(error){toast(error.message,'error');setBusy(form,false);}
    }));
  }

  function initUploadForms() {
    $$('[data-trigger-upload]').forEach(button => button.addEventListener('click', () => button.closest('form')?.elements.file?.click()));
    $$('[data-upload-form] input[type="file"]').forEach(input => input.addEventListener('change', () => { if (input.files?.length) input.closest('form')?.requestSubmit(); }));
    $$('[data-upload-form]').forEach(form => form.addEventListener('submit', async event => {
      event.preventDefault(); const file = form.elements.file.files?.[0];
      if (!file) { toast('একটি ছবি নির্বাচন করুন।', 'error'); return; }
      const data = new FormData(); data.append('file', file);
      try { const result = await api('/api/v1/media/upload', 'POST', data, true); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    }));
  }

  function initBuilderActions() {
    const homeCategoryOptions = $('[data-home-category-options]')?.innerHTML || '<option value="">ক্যাটাগরি বাছুন</option>';
    const makeHomeSectionRow = (index) => {
      const row = document.createElement('div'); row.className = 'builder-section home-section-editor'; row.dataset.sectionKey = `custom-${Date.now()}-${index}`;
      row.innerHTML = `<span class="drag-handle">⠿</span><div class="home-section-fields"><label>সেকশনের নাম<input data-home-title aria-label="Section title" value="নতুন সেকশন ${index}"></label><label>কোন পেজের কনটেন্ট<select data-home-source><option value="newest">সর্বশেষ আর্টিকেল (/free)</option><option value="popular">জনপ্রিয় আর্টিকেল (/popular)</option><option value="videos">ভিডিও (/videos)</option><option value="category">নির্দিষ্ট ক্যাটাগরি</option></select></label><label data-home-category-wrap hidden>ক্যাটাগরি<select data-home-category>${homeCategoryOptions}</select></label></div><button type="button" data-move-up aria-label="উপরে">↑</button><button type="button" data-move-down aria-label="নিচে">↓</button><button type="button" data-remove-section aria-label="মুছুন">×</button>`;
      return row;
    };
    $('[data-add-home-section]')?.addEventListener('click', () => {
      const list = $('[data-home-sections]'); if (!list) return;
      list.appendChild(makeHomeSectionRow(list.children.length + 1));
    });
    $('[data-home-sections]')?.addEventListener('click', event => {
      const row = event.target.closest('.builder-section'); if (!row) return;
      if (event.target.matches('[data-remove-section]')) row.remove();
      if (event.target.matches('[data-move-up]') && row.previousElementSibling) row.parentNode.insertBefore(row, row.previousElementSibling);
      if (event.target.matches('[data-move-down]') && row.nextElementSibling) row.parentNode.insertBefore(row.nextElementSibling, row);
    });
    $('[data-home-sections]')?.addEventListener('change', event => {
      if (event.target.matches('[data-home-source]')) {
        const row = event.target.closest('.home-section-editor');
        const categoryWrap = row?.querySelector('[data-home-category-wrap]');
        if (categoryWrap) categoryWrap.hidden = event.target.value !== 'category';
      }
    });
    $('[data-save-home-sections]')?.addEventListener('click', async () => {
      const sections = $$('[data-home-sections] .builder-section').map((row, index) => {
        const source = row.querySelector('[data-home-source]')?.value || 'newest';
        return {
          section_key: row.dataset.sectionKey || `section-${index}`,
          section_type: source === 'videos' ? 'videos' : source === 'popular' ? 'popular' : 'articles',
          config: {
            title: row.querySelector('[data-home-title]')?.value || 'Section',
            source,
            category_id: source === 'category' ? row.querySelector('[data-home-category]')?.value || '' : '',
            limit: 8
          },
          is_visible: true
        };
      });
      try { const result = await api('/api/v1/admin/homepage', 'PUT', { sections }); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    });
    $('[data-add-nav-item]')?.addEventListener('click', () => {
      const list = $('[data-nav-items]'); if (!list) return;
      const row = document.createElement('div'); row.className = 'builder-section';
      row.innerHTML = '<input placeholder="মেনু লেবেল" aria-label="লেবেল"><input placeholder="/path" aria-label="লিংক"><button type="button" data-move-up>↑</button><button type="button" data-move-down>↓</button><button type="button" data-remove-section>×</button>';
      list.appendChild(row);
    });
    $('[data-nav-items]')?.addEventListener('click', event => {
      const row = event.target.closest('.builder-section'); if (!row) return;
      if (event.target.matches('[data-remove-section]')) row.remove();
      if (event.target.matches('[data-move-up]') && row.previousElementSibling) row.parentNode.insertBefore(row,row.previousElementSibling);
      if (event.target.matches('[data-move-down]') && row.nextElementSibling) row.parentNode.insertBefore(row.nextElementSibling,row);
    });
    $('[data-save-navigation]')?.addEventListener('click', async () => {
      const items = $$('[data-nav-items] .builder-section').map(row => ({ label: $('input[aria-label="লেবেল"]', row)?.value || '', target_value: $('input[aria-label="লিংক"]', row)?.value || '/', is_visible:true }));
      try { const result = await api('/api/v1/admin/navigation', 'PUT', { items }); toast(result.message); }
      catch (error) { toast(error.message, 'error'); }
    });
    const footerList = $('[data-footer-sections]');
    const createFooterLink = (label = '', url = '/') => {
      const row = document.createElement('div'); row.className = 'footer-link-row'; row.dataset.footerLinkRow = '';
      const labelInput = document.createElement('input'); labelInput.dataset.footerLabel = ''; labelInput.placeholder = 'লিংকের নাম'; labelInput.setAttribute('aria-label', 'লিংকের নাম'); labelInput.value = label;
      const urlInput = document.createElement('input'); urlInput.dataset.footerUrl = ''; urlInput.placeholder = '/about অথবা https://...'; urlInput.setAttribute('aria-label', 'লিংক ঠিকানা'); urlInput.value = url;
      const remove = document.createElement('button'); remove.type = 'button'; remove.className = 'button button-ghost button-small'; remove.dataset.removeFooterLink = ''; remove.textContent = '×'; remove.setAttribute('aria-label', 'লিংক সরান');
      row.append(labelInput, urlInput, remove); return row;
    };
    const createFooterSection = (title = 'নতুন কলাম') => {
      const section = document.createElement('section'); section.className = 'footer-builder-section'; section.dataset.footerSection = '';
      section.innerHTML = '<div class="footer-builder-heading"><label>কলামের নাম<input data-footer-title maxlength="80"></label><button type="button" class="button button-danger button-small" data-remove-footer-section>কলাম মুছুন</button></div><div class="footer-link-list" data-footer-links></div><button type="button" class="button button-ghost button-small" data-add-footer-link>＋ লিংক যোগ করুন</button>';
      $('[data-footer-title]', section).value = title;
      return section;
    };
    $('[data-add-footer-section]')?.addEventListener('click', () => footerList?.appendChild(createFooterSection()));
    footerList?.addEventListener('click', event => {
      const section = event.target.closest('[data-footer-section]');
      if (event.target.matches('[data-remove-footer-section]')) section?.remove();
      if (event.target.matches('[data-add-footer-link]')) section?.querySelector('[data-footer-links]')?.appendChild(createFooterLink());
      if (event.target.matches('[data-remove-footer-link]')) event.target.closest('[data-footer-link-row]')?.remove();
    });
    $$('[data-save-footer]').forEach(saveButton=>saveButton.addEventListener('click', async () => {
      const sections = $$('[data-footer-section]', footerList).map(section => ({
        title: $('[data-footer-title]', section)?.value?.trim() || '',
        items: $$('[data-footer-link-row]', section).map(row => ({
          label: $('[data-footer-label]', row)?.value?.trim() || '',
          url: $('[data-footer-url]', row)?.value?.trim() || '/'
        }))
      }));
      const socialLinks = $$('[data-social-row]', document).map(row => ({label: $('[data-social-label]',row)?.value?.trim() || '', url: $('[data-social-url]',row)?.value?.trim() || ''}));
      const copyrightText = $('[data-copyright-text]')?.value || '';
      try { const result = await api('/api/v1/admin/footer','PUT',{sections}); await api('/api/v1/admin/footer/extended','PUT',{social_links:socialLinks,copyright_text:copyrightText}); toast(result.message || 'Footer সংরক্ষণ হয়েছে।'); }
      catch(error){toast(error.message,'error');}
    }));
    $('[data-add-social]')?.addEventListener('click',()=>{const box=$('[data-footer-socials]');if(!box)return;const row=document.createElement('div');row.className='footer-link-row';row.dataset.socialRow='';row.innerHTML='<input data-social-label placeholder="চ্যানেলের নাম / Amar channel link"><input data-social-url placeholder="youtube.com/@yourchannel"><span class="social-platform-preview" data-social-platform>website</span><button type="button" class="button button-danger button-small" data-remove-social>×</button>';box.appendChild(row);});
    $('[data-footer-socials]')?.addEventListener('click',event=>{if(event.target.matches('[data-remove-social]'))event.target.closest('[data-social-row]')?.remove();});
  }

  function initUsernameSuggestions() {
    $$('[data-username-suggest]').forEach(input => {
      const panel = input.parentElement.querySelector('[data-username-suggestions]');
      let requestTimer = 0;
      input.addEventListener('input', () => {
        window.clearTimeout(requestTimer);
        const raw = input.value.trim().replace(/^@+/, '');
        if (!panel) return;
        panel.replaceChildren();
        if (raw.length < 3) return;
        requestTimer = window.setTimeout(async () => {
          try {
            const result = await api(`/api/v1/usernames/suggestions?username=${encodeURIComponent(raw)}`);
            const info = result.data || {};
            const note = document.createElement('p'); note.className = info.available ? 'username-available' : 'username-taken';
            note.textContent = info.available ? `@${info.username} ব্যবহার করা যাবে।` : `@${info.username} আগে থেকেই ব্যবহৃত। এই ৩টি চেষ্টা করুন:`;
            panel.appendChild(note);
            (info.available ? [] : (info.suggestions || [])).forEach(candidate => {
              const button = document.createElement('button'); button.type = 'button'; button.className = 'username-suggestion'; button.textContent = `@${candidate}`;
              button.addEventListener('click', () => { input.value = `@${candidate}`; panel.replaceChildren(); input.dispatchEvent(new Event('change', { bubbles: true })); });
              panel.appendChild(button);
            });
          } catch (error) {
            const note = document.createElement('small'); note.className = 'muted'; note.textContent = error.message; panel.appendChild(note);
          }
        }, 300);
      });
    });
  }

  function initRequestedAdminWorkflows() {
    // Owner Gmail change: current password + OTP to the new inbox.
    const ownerStart = $('[data-owner-email-start]');
    const ownerConfirm = $('[data-owner-email-confirm]');
    ownerStart?.addEventListener('submit', async event => {
      event.preventDefault(); setBusy(ownerStart, true);
      try {
        const result = await api('/api/v1/admin/security/owner-email/start', 'POST', formObject(ownerStart));
        if (result.data?.same) { toast(result.message); setBusy(ownerStart, false); return; }
        if (ownerConfirm) ownerConfirm.hidden = false;
        const note = $('[data-owner-email-note]');
        if (note) note.textContent = result.data?.dev_otp ? `Local test OTP: ${result.data.dev_otp}` : `OTP পাঠানো হয়েছে: ${result.data?.email || ''}`;
        toast(result.message || 'নতুন Gmail-এ OTP পাঠানো হয়েছে।'); setBusy(ownerStart, false);
      } catch (error) { toast(error.message, 'error'); setBusy(ownerStart, false); }
    });
    ownerConfirm?.addEventListener('submit', async event => {
      event.preventDefault(); setBusy(ownerConfirm, true);
      try { const result = await api('/api/v1/admin/security/owner-email/confirm', 'POST', formObject(ownerConfirm)); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); setBusy(ownerConfirm, false); }
    });

    // Owner name/username changes require the current password.
    $('[data-admin-security-profile]')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; setBusy(form, true);
      const payload = formObject(form);
      payload.username = String(payload.username || '').replace(/^@+/, '');
      try {
        const result = await api('/api/v1/admin/security/profile', 'POST', payload);
        toast(result.message); window.location.reload();
      } catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    });

    // Admin password changes require the current password and revoke other sessions.
    $('[data-admin-password-change]')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; setBusy(form, true);
      try {
        const result = await api('/api/v1/admin/security/password', 'POST', formObject(form));
        toast(result.message); form.reset(); setBusy(form, false);
      } catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    });

    // Additional password-protected owner fields.
    $('[data-admin-security-factor]')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; setBusy(form, true);
      try { const result = await api('/api/v1/admin/security/factors', 'POST', formObject(form)); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    });
    $$('[data-security-factor-delete]').forEach(button => button.addEventListener('click', async () => {
      if (!window.confirm('এই Security Field মুছে ফেললে পরবর্তী Login-এ আর এটি লাগবে না। মুছবেন?')) return;
      try { const result = await api(`/api/v1/admin/security/factors/${button.dataset.securityFactorDelete}`, 'DELETE'); toast(result.message); button.closest('.list-row')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));

    // Release or re-block a deleted account email.
    $$('[data-deleted-email-allow]').forEach(button => button.addEventListener('click', async () => {
      if (!confirm(`${button.dataset.deletedEmailAllow} Gmail-টি দিয়ে আবার Signup-এর অনুমতি দেবেন?`)) return;
      try { const result = await api('/api/v1/admin/deleted-account-emails/allow', 'POST', { email: button.dataset.deletedEmailAllow }); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-deleted-email-block]').forEach(button => button.addEventListener('click', async () => {
      if (!confirm(`${button.dataset.deletedEmailBlock} Gmail আবার ব্লক করবেন?`)) return;
      try { const result = await api('/api/v1/admin/deleted-account-emails/block', 'POST', { email: button.dataset.deletedEmailBlock }); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    }));

    // Replies are saved to the inbox and sent through the configured SMTP sender.
    $$('[data-contact-reply]').forEach(form => form.addEventListener('submit', async event => {
      event.preventDefault(); setBusy(form, true);
      try {
        const result = await api(`/api/v1/admin/contact-messages/${form.dataset.messageId}/reply`, 'POST', formObject(form));
        toast(result.message); window.location.reload();
      } catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    }));

    // Subcategory soft-disable leaves historical article/category relations intact.
    $$('[data-subcategory-delete]').forEach(button => button.addEventListener('click', async () => {
      if (!confirm('এই Subcategory নিষ্ক্রিয় করবেন? পুরোনো Article সম্পর্ক থাকবে।')) return;
      try { const result = await api(`/api/v1/admin/subcategories/${button.dataset.subcategoryDelete}`, 'DELETE'); toast(result.message); button.closest('.admin-record')?.remove(); }
      catch (error) { toast(error.message, 'error'); }
    }));

    // Separate staff identities with strictly scoped page access.
    $('[data-staff-create]')?.addEventListener('submit', async event => {
      event.preventDefault(); const form = event.currentTarget; const payload = formObject(form);
      payload.page_ids = $$('input[name="page_ids"]:checked', form).map(input => Number(input.value));
      setBusy(form, true);
      try { const result = await api('/api/v1/admin/staff', 'POST', payload); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); setBusy(form, false); }
    });
    $$('[data-staff-revoke]').forEach(button => button.addEventListener('click', async () => {
      if (!confirm('এই Staff-এর সব Access বাতিল করে Account বন্ধ করবেন?')) return;
      try { const result = await api(`/api/v1/admin/staff/${button.dataset.staffRevoke}`, 'DELETE'); toast(result.message); window.location.reload(); }
      catch (error) { toast(error.message, 'error'); }
    }));
    $$('[data-staff-access-edit]').forEach(button => button.addEventListener('click', () => {
      const modal = $('#globalModal'); const body = $('#modalBody'); if (!modal || !body) return;
      const selected = new Set((button.dataset.pageIds || '').split(',').filter(Boolean));
      const options = $$('[data-staff-option]');
      $('#modalTitle').textContent = 'Staff পেজ Access পরিবর্তন'; body.replaceChildren();
      options.forEach(option => {
        const label = document.createElement('label'); label.className = 'check-label staff-modal-option';
        const input = document.createElement('input'); input.type = 'checkbox'; input.value = option.value; input.checked = selected.has(option.value);
        label.append(input, document.createTextNode(` ${option.dataset.staffLabel || option.value}`)); body.appendChild(label);
      });
      $('#modalConfirm').onclick = async () => {
        const page_ids = $$('input[type="checkbox"]', body).filter(x => x.checked).map(x => Number(x.value));
        try { const result = await api(`/api/v1/admin/staff/${button.dataset.staffAccessEdit}/access`, 'PUT', { page_ids }); toast(result.message); modal.hidden = true; window.location.reload(); }
        catch (error) { toast(error.message, 'error'); }
      };
      modal.hidden = false;
    }));
  }

  function initMisc() {
    $$('[data-open-report]').forEach(button => button.addEventListener('click', () => {
      const modal = $('#globalModal'); const body = $('#modalBody');
      if (!modal || !body) return;
      const type = button.dataset.targetType || 'article';
      const id = button.dataset.targetId || '';
      $('#modalTitle').textContent = 'কনটেন্ট রিপোর্ট করুন';
      body.innerHTML = `<label class="form-label">রিপোর্টের কারণ<select id="reportReason"><option value="ভুল বা বিভ্রান্তিকর তথ্য">ভুল বা বিভ্রান্তিকর তথ্য</option><option value="কপিরাইট সমস্যা">কপিরাইট সমস্যা</option><option value="স্প্যাম বা বিজ্ঞাপন">স্প্যাম বা বিজ্ঞাপন</option><option value="হয়রানি বা অনুপযুক্ত কনটেন্ট">হয়রানি বা অনুপযুক্ত কনটেন্ট</option><option value="অন্যান্য">অন্যান্য</option></select></label><textarea id="reportExtra" rows="3" placeholder="অতিরিক্ত তথ্য (ঐচ্ছিক)"></textarea>`;
      const confirm = $('#modalConfirm');
      confirm.onclick = async () => {
        const reason = `${$('#reportReason')?.value || 'অন্যান্য'}: ${$('#reportExtra')?.value || ''}`.trim();
        try { const result = await api('/api/v1/reports', 'POST', { target_type: type, target_id: Number(id), reason }); toast(result.message || 'রিপোর্ট পাঠানো হয়েছে।'); modal.hidden = true; }
        catch (error) { toast(error.message, 'error'); }
      };
      modal.hidden = false;
    }));
    document.addEventListener('click', event => {
      if (event.target.matches('[data-close-modal]') || event.target.id === 'globalModal') $('#globalModal').hidden = true;
      if (event.target.matches('[data-close-filter]')) $('[data-filter-sheet]')?.classList.remove('open');
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        $('.workspace-shell')?.classList.remove('drawer-open');
        $('#publicMobileDrawer')?.classList.remove('open');
        $('[data-filter-sheet]')?.classList.remove('open');
      }
    });
    // Add a consistent active state and a11y label to tiny links only where missing.
    $$('a[href]').forEach(link => { if (link.textContent.trim() === '') link.setAttribute('aria-label', 'লিংক খুলুন'); });
  }

  document.addEventListener('DOMContentLoaded', () => {
    initNavigation(); initSlider(); initFilters(); initAuth(); initGenericForms(); initArticleEditor(); initProfileForms();
    initLanguagePicker(); initImageCropping(); initInfiniteFeeds(); initSocialAutoIcons();
    initUserActions(); initAdminActions(); initUploadForms(); initBuilderActions(); initAdminConfigForms(); initCreatorAnalytics(); initUsernameSuggestions(); initRequestedAdminWorkflows(); initMisc();
  });
})();
