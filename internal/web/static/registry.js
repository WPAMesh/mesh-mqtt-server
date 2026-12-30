// Node registry: small conveniences. Every page also works without this file.
document.addEventListener('click', (e) => {
  const button = e.target.closest('[data-copy]');
  if (!button) return;
  navigator.clipboard.writeText(button.dataset.copy).then(() => {
    button.textContent = 'Copied';
    setTimeout(() => { button.textContent = 'Copy'; }, 2000);
  });
});

document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('details');
  if (!form) return;

  // Choosing a known antenna fills in its gain. Switching to an unknown one
  // clears a gain we filled in, but never one that was typed.
  const antenna = form.elements.antenna;
  const knownGain = () => antenna.selectedOptions[0].dataset.gain || '';
  let filled = knownGain();
  antenna.addEventListener('change', () => {
    const gain = knownGain();
    if (gain || form.elements.gain.value === filled) form.elements.gain.value = gain;
    filled = gain;
  });

  // The tilt slider writes to the plain tilt box, which stays empty until the
  // slider is used, so nobody saves a tilt they didn't choose.
  const tilt = form.elements.tilt;
  const slider = document.getElementById('tilt-range');
  const clear = document.getElementById('tilt-clear');
  const directions = ['N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW'];
  const draw = () => {
    const typed = tilt.value.trim();
    const known = typed !== '';
    const angle = known ? Number(typed) : 45;
    const lean = angle === 0 ? 'flat' : angle === 90 ? 'upright' : `${angle}° from flat`;
    const facing = form.querySelector('[name="facing"]:checked');
    document.getElementById('tilt-text').textContent = known ? lean : 'not set';
    slider.setAttribute('aria-valuetext', known ? lean : 'not set');
    slider.classList.toggle('is-unset', !known);
    clear.hidden = !known;

    const panel = document.getElementById('panel-tilt');
    panel.setAttribute('transform', `rotate(${angle} 110 72)`);
    panel.classList.toggle('is-unset', !known);
    const arrow = document.getElementById('panel-facing');
    arrow.setAttribute('transform', `rotate(${facing ? directions.indexOf(facing.value) * 45 : 0} 110 180)`);
    arrow.classList.toggle('is-hidden', !facing);

    let text = 'Set the tilt and direction';
    if (known && angle === 0) text = 'Lying flat';
    else if (known && facing) text = `Faces ${facing.dataset.name}, ${lean}`;
    else if (known) text = `Tilted ${lean}. Which way does it face?`;
    else if (facing) text = `Faces ${facing.dataset.name}. Set the tilt`;
    if (known && angle === 90 && !facing) text = 'Upright. Which way does it face?';
    document.getElementById('panel-text').textContent = text;
  };
  const set = () => { tilt.value = slider.value; draw(); };
  slider.addEventListener('input', set);
  // Choosing the spot the slider already rests on sends no input event
  slider.addEventListener('click', set);
  slider.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); set(); }
  });
  clear.addEventListener('click', () => { tilt.value = ''; slider.value = 45; draw(); slider.focus(); });
  form.addEventListener('change', draw);

  if (tilt.value.trim() !== '') slider.value = tilt.value;
  const usable = tilt.value.trim() === '' || (Number(tilt.value) >= 0 && Number(tilt.value) <= 90);
  if (usable) { // leave the box showing if it holds a mistake to correct
    document.getElementById('tilt-typed').hidden = true;
    document.getElementById('tilt-slide').hidden = false;
    document.getElementById('panel-picture').hidden = false;
    draw();
  }
});
