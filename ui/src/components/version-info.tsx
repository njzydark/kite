import { useVersionInfo } from '@/lib/api'
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/tooltip'

export function VersionInfo() {
  const { data } = useVersionInfo()
  const rawVersion = data?.version?.trim().replace(/^v/i, '')
  const version = rawVersion ? `v${rawVersion}` : ''
  const commit = data?.commitId?.trim() || ''
  if (!version && !commit) return null

  const shortCommit = commit.slice(0, 7)
  // Dev builds may already include the commit in the version.
  const embedded = shortCommit && version.includes(shortCommit)
  const suffix = version.endsWith(commit) ? commit : shortCommit
  const hasSuffix = suffix && version.endsWith(suffix)
  const label = hasSuffix
    ? version.slice(0, -suffix.length) + commit
    : [version, commit].filter(Boolean).join(' • ')
  const Tag = commit ? 'a' : 'span'

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Tag
          href={
            commit
              ? `https://github.com/kite-org/kite/commit/${commit}`
              : undefined
          }
          target={commit ? '_blank' : undefined}
          rel={commit ? 'noopener noreferrer' : undefined}
          tabIndex={0}
          className="relative flex w-fit max-w-full items-center whitespace-nowrap font-mono text-2xs leading-tight text-muted-foreground/60 [&[href]]:hover:text-primary/80 [&[href]]:hover:underline"
        >
          {version && (
            <span className="truncate">
              {hasSuffix ? version.slice(0, -suffix.length) : version}
            </span>
          )}
          {shortCommit && (!embedded || hasSuffix) && (
            <span className="shrink-0 whitespace-pre">
              {version && !embedded && ' • '}
              {shortCommit}
            </span>
          )}
        </Tag>
      </TooltipTrigger>
      <TooltipContent
        side="bottom"
        className="max-w-[min(24rem,90vw)] break-all font-mono"
      >
        {label}
      </TooltipContent>
    </Tooltip>
  )
}
