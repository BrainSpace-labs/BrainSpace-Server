const link = location.href
const isWhole = /^#[A-Za-z0-9_-]{43}$/.test(location.hash)
const isMac = /^Mac/.test(navigator.platform) && navigator.maxTouchPoints < 2
const isWindowsLinuxOrAndroid = /^(Win|Linux)/.test(navigator.platform) || /Android/.test(navigator.userAgent)
const part = (id) => document.getElementById(id)
const show = (id) => {
  part(id).hidden = false
}

const copy = async () => {
  try {
    await navigator.clipboard.writeText(link)
  } catch {
    show('byhand')
    return
  }
  const label = part('copylabel')
  label.textContent = 'Copied!'
  part('copy').classList.add('done')
  setTimeout(() => {
    label.textContent = 'Copy link'
    part('copy').classList.remove('done')
  }, 2000)
}

const launch = () => {
  const scene = part('scene')
  scene.classList.remove('launch')
  void scene.offsetWidth
  scene.classList.add('launch')
}

addEventListener('hashchange', () => location.reload())

if (!isWhole) show('cut')
else {
  show('copy')
  show('paste')
  part('copy').addEventListener('click', copy)
  if (isMac || isWindowsLinuxOrAndroid) {
    show('open')
    part('open').href = `brainspace://join?link=${encodeURIComponent(link)}`
    part('open').addEventListener('click', launch)
  } else {
    part('copy').dataset.variant = 'default'
    part('copy').classList.replace('button-variant-outline', 'button-variant-default')
  }
}
