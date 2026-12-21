'use strict';

const filter = document.querySelector('#evidence-filter');
const evidence = [...document.querySelectorAll('[data-evidence]')];
const count = document.querySelector('#evidence-count');
const empty = document.querySelector('#no-evidence');

function filterEvidence() {
  const query = filter.value.trim().toLowerCase();
  let matches = 0;
  for (const item of evidence) {
    item.hidden = !item.textContent.toLowerCase().includes(query);
    if (!item.hidden) matches += 1;
  }
  count.textContent = `${matches} of ${evidence.length} entries`;
  empty.hidden = matches !== 0;
}

filter.addEventListener('input', filterEvidence);
filterEvidence();
document.querySelector('#filter-controls').hidden = false;
