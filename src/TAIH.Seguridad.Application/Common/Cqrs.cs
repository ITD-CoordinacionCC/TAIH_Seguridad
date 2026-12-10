using MediatR;

namespace TAIH.Seguridad.Application.Common;

/// <summary>
/// Operación de escritura. Sus handlers usan los repositorios de escritura,
/// que se conectan a la base primaria (ConnectionStrings:Seguridad).
/// </summary>
public interface ICommand<out TResponse> : IRequest<TResponse> { }

/// <summary>
/// Operación de solo lectura. Sus handlers usan <see cref="Queries.ISeguridadLecturaRepository"/>,
/// que se conecta a la réplica (ConnectionStrings:SeguridadLectura) y nunca guarda cambios.
/// </summary>
public interface IQuery<out TResponse> : IRequest<TResponse> { }

public interface ICommandHandler<in TCommand, TResponse> : IRequestHandler<TCommand, TResponse>
    where TCommand : ICommand<TResponse> { }

public interface IQueryHandler<in TQuery, TResponse> : IRequestHandler<TQuery, TResponse>
    where TQuery : IQuery<TResponse> { }
