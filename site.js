const terminal = document.querySelector('#terminal');
const opener = document.querySelector('#open-terminal');
const input = document.querySelector('#command');
const output = document.querySelector('#terminal-output');
const answers = {
  help: 'whoami   Read the operator profile\nnotes    Browse the field notes\ncontact  Jump to contact information\nclear    Clear the terminal\nexit     Close the terminal',
  whoami: 'Nova / Aryan Jaiswal\nOSCP+ · Bug hunter · CTF player'
};

function printLine(value, className = '') {
  const line = document.createElement('p');
  line.className = className;
  line.textContent = value;
  output.append(line);
  output.scrollTop = output.scrollHeight;
}

if (typeof terminal.showModal === 'function') {
  opener.hidden = false;
  opener.addEventListener('click', () => {
    terminal.showModal();
    input.focus();
  });
  terminal.querySelector('.close').addEventListener('click', () => terminal.close());
  document.querySelector('#terminal-form').addEventListener('submit', event => {
    event.preventDefault();
    const command = input.value.trim().toLowerCase();
    input.value = '';
    if (!command) return;
    printLine('$ ' + command, 'echo');
    if (command === 'clear') {
      output.replaceChildren();
    } else if (command === 'exit') {
      terminal.close();
    } else if (command === 'notes' || command === 'contact') {
      terminal.close();
      location.hash = command;
      const heading = document.querySelector('#' + command + ' h2');
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    } else {
      printLine(Object.hasOwn(answers, command) ? answers[command] : 'Unknown command. Type help for the list.');
    }
  });
}
