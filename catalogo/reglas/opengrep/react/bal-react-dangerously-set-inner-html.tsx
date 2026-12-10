export function Nota({ nota }: { nota: { html: string } }) {
  return (
    <div>
      {/* ruleid: bal-react-dangerously-set-inner-html */}
      <div dangerouslySetInnerHTML={{ __html: nota.html }} />
      {/* ok: bal-react-dangerously-set-inner-html */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(nota.html) }} />
      {/* ok: bal-react-dangerously-set-inner-html */}
      <div dangerouslySetInnerHTML={{ __html: '<b>fijo</b>' }} />
    </div>
  )
}
