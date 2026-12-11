const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const terminal = document.querySelector('#terminalText');
if (terminal) {
  const messages = [
    'waiting for the first challenge...',
    'listening for incoming submissions...',
    'your next clue could be anywhere.',
    'ready when you are.'
  ];
  let index = 0;
  if (!reduceMotion) {
    window.setInterval(() => {
      index = (index + 1) % messages.length;
      terminal.textContent = messages[index];
    }, 3600);
  }
}
