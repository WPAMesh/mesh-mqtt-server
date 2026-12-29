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

  // Choosing a known antenna fills in its gain
  form.elements.antenna.addEventListener('change', (e) => {
    const gain = e.target.selectedOptions[0].dataset.gain;
    if (gain) form.elements.gain.value = gain;
  });

  // The picture follows the panel's tilt and direction
  const picture = document.getElementById('panel-picture');
  const directions = ['N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW'];
  function draw() {
    const facing = form.querySelector('[name="facing"]:checked');
    const typed = form.elements.tilt.value.trim();
    const tilt = Number(typed);
    const known = facing && typed !== '' && tilt >= 0 && tilt <= 90;
    picture.hidden = !known;
    if (!known) return;
    document.getElementById('panel-tilt').setAttribute('transform', `rotate(${tilt} 110 72)`);
    document.getElementById('panel-facing').setAttribute('transform', `rotate(${directions.indexOf(facing.value) * 45} 110 180)`);
    const angle = tilt === 0 ? 'flat' : tilt === 90 ? 'upright' : `${tilt}° from flat`;
    document.getElementById('panel-text').textContent = `Faces ${facing.dataset.name}, ${angle}`;
  }
  form.addEventListener('input', draw);
  draw();
});
