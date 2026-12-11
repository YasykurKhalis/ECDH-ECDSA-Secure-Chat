// JavaScript minimal untuk UI client dan dashboard. TIDAK ada kriptografi di sini.
// Server Python mengirim potongan HTML yang sudah jadi; browser hanya
// menempelkannya ke halaman dan mengirim isi form kembali ke server.
const socket = new WebSocket(`ws://${location.host}/ws`);

socket.onmessage = (event) => {
  const { target, html, insert } = JSON.parse(event.data);
  const element = document.getElementById(target);
  if (!element) return;
  if (insert) {
    element.insertAdjacentHTML(insert, html);
    if (insert === "beforeend") element.scrollTop = element.scrollHeight;
  } else {
    element.outerHTML = html;
  }
};

socket.onclose = () => document.body.classList.add("disconnected");

// Setiap <form> dikirim sebagai JSON, misalnya {"action": "send", "text": "halo"}
document.addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.target;
  socket.send(JSON.stringify(Object.fromEntries(new FormData(form))));
  if ("reset" in form.dataset) form.reset();
});

// Checkbox ber-data-action (misalnya mode tidak aman) dikirim saat diubah
document.addEventListener("change", (event) => {
  const box = event.target;
  if (box.dataset.action) socket.send(JSON.stringify({ action: box.dataset.action, value: box.checked }));
});
