import { useTranslation } from 'react-i18next'
import {
  clampMinSide,
  clampQuality,
  clampThreshold,
  defaultThreshold,
  FRAME_CHOICES,
  perceptualBits,
  PERCEPTUAL_ALGORITHMS,
  type CompareParams,
  type PerceptualParams,
} from '../../utils/perceptual'

interface PerceptualOptionsProps {
  value: PerceptualParams
  onChange: (value: PerceptualParams) => void
}

// "Empreintes perceptuelles": what to hash and how -- the algorithms, images
// and/or recordings (with how many pictures of each), the eight orientations,
// the smallest picture. The size limit and "Recalculer" are the window's own.
export function PerceptualOptions({ value, onChange }: PerceptualOptionsProps) {
  const { t } = useTranslation()
  const set = (change: Partial<PerceptualParams>) => onChange({ ...value, ...change })
  return (
    <div className="treatment-perceptual">
      <p className="modal-note">{t('treatmentSources.perceptualNote')}</p>
      <fieldset className="treatment-hash-choice">
        <legend>{t('treatmentSources.perceptualAlgorithms')}</legend>
        {PERCEPTUAL_ALGORITHMS.map((a) => (
          <label key={a}>
            <input
              type="checkbox"
              checked={value.algorithms.includes(a)}
              onChange={(e) =>
                set({
                  algorithms: PERCEPTUAL_ALGORITHMS.filter((x) =>
                    x === a ? e.target.checked : value.algorithms.includes(x),
                  ),
                })
              }
            />{' '}
            {t(`treatmentSources.algo${a}`)}
          </label>
        ))}
      </fieldset>
      <fieldset className="treatment-hash-choice">
        <legend>{t('treatmentSources.perceptualKinds')}</legend>
        <label>
          <input
            type="checkbox"
            checked={value.images}
            onChange={(e) => set({ images: e.target.checked })}
          />{' '}
          {t('treatmentSources.perceptualImages')}
        </label>
        <label>
          <input
            type="checkbox"
            checked={value.videos}
            onChange={(e) => set({ videos: e.target.checked })}
          />{' '}
          {t('treatmentSources.perceptualVideos')}
        </label>
        {/* Always drawn: the rest of the window must not move with the choice. */}
        <label title={t('treatmentSources.perceptualFramesHint')}>
          {t('treatmentSources.perceptualFrames')}{' '}
          <select
            value={value.frames}
            disabled={!value.videos}
            onChange={(e) => set({ frames: Number(e.target.value) })}
          >
            {FRAME_CHOICES.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
      </fieldset>
      <label title={t('treatmentSources.perceptualOrientationsHint')}>
        <input
          type="checkbox"
          checked={value.orientations}
          onChange={(e) => set({ orientations: e.target.checked })}
        />{' '}
        {t('treatmentSources.perceptualOrientations')}
      </label>
      <div title={t('treatmentSources.perceptualMinSideHint')}>
        <label>
          {t('treatmentSources.perceptualMinSide')}{' '}
          <input
            type="number"
            className="treatment-number"
            min={0}
            max={4096}
            step={1}
            value={value.minSide}
            onChange={(e) => set({ minSide: clampMinSide(Number(e.target.value)) })}
          />{' '}
          {t('treatmentSources.perceptualMinSideUnit')}
        </label>
      </div>
    </div>
  )
}

interface PerceptualCompareOptionsProps {
  // The algorithms of the bases checked: a threshold each.
  algorithms: string[]
  value: CompareParams
  onChange: (value: CompareParams) => void
}

// "Comparaison d'empreintes perceptuelles": how far a hash may be from an
// entry of a base to match (one threshold per algorithm of the bases checked,
// and only those), and the lowest quality of picture compared.
export function PerceptualCompareOptions({
  algorithms,
  value,
  onChange,
}: PerceptualCompareOptionsProps) {
  const { t } = useTranslation()
  return (
    <div className="treatment-perceptual">
      <h4 className="modal-subheading">{t('treatmentSources.thresholdsHeading')}</h4>
      {/* Only the algorithms of the bases checked: a distance means nothing
          for another. */}
      {PERCEPTUAL_ALGORITHMS.filter((a) => algorithms.includes(a)).map((a) => (
        <label key={a}>
          {t('treatmentSources.thresholdLabel', { algorithm: a })}{' '}
          <input
            type="number"
            className="treatment-number"
            min={0}
            max={perceptualBits(a)}
            step={1}
            value={value.thresholds[a] ?? defaultThreshold(a)}
            onChange={(e) =>
              onChange({
                ...value,
                thresholds: {
                  ...value.thresholds,
                  [a]: clampThreshold(a, Number(e.target.value)),
                },
              })
            }
          />{' '}
          {t('treatmentSources.thresholdOf', { bits: perceptualBits(a) })}
        </label>
      ))}
      <p className="modal-note">{t('treatmentSources.thresholdsHint')}</p>
      <div title={t('treatmentSources.minQualityHint')}>
        <label>
          {t('treatmentSources.minQuality')}{' '}
          <input
            type="number"
            className="treatment-number"
            min={0}
            max={100}
            step={1}
            value={value.minQuality}
            onChange={(e) =>
              onChange({ ...value, minQuality: clampQuality(Number(e.target.value)) })
            }
          />
        </label>
      </div>
    </div>
  )
}
